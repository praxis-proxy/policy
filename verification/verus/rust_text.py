# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors
"""Read Rust source as text, without a parser."""

from __future__ import annotations

import re
from collections.abc import Iterator
from functools import lru_cache

USE = re.compile(r"\buse\s+([^;]*);")
FUNCTION_START = re.compile(r"^\s*(?:pub(?:\(\w+\))? )?(?:(?:async|const|unsafe) )*fn \w+(?:<[^()]*>)?\(")
ITEM_WORD = re.compile(
    r"\b(?:const|enum|fn|impl|macro_rules|mod|pub|static|struct|trait|type|union|unsafe|use)\b"
)
# What a stretch of Rust can hide code in, or make look like code.
TOKEN = re.compile(
    r"""(?P<line>//[^\n]*)|(?P<block>/\*)|\b(?:b|c)?r(?P<raw>\#*)"|(?P<text>"(?:[^"\\]|\\.)*(?:"|\Z))"""
    r"""|(?P<char>'(?:\\(?:x..|u\{[^}]*\}|.)|[^\\'\n])')""",
    re.S,
)
NOT_A_TYPE = set(
    "as const crate dyn enum extern fn for impl in mut pub self struct super type union unsafe where "
    "bool char f32 f64 i8 i16 i32 i64 i128 isize str u8 u16 u32 u64 u128 usize".split()
)


class MissingCode(Exception):
    """A path or item named by a claim does not exist."""


def tokens(text: str) -> Iterator[tuple[str, int, int]]:
    """Yield the kind, start and end of each comment and literal."""
    position = 0
    while match := TOKEN.search(text, position):
        kind, end = match.lastgroup or "raw", match.end()
        if kind == "block":
            depth = 1
            while depth and (mark := re.compile(r"/\*|\*/").search(text, end)):
                depth, end = depth + (1 if mark[0] == "/*" else -1), mark.end()
            end = len(text) if depth else end
        elif kind == "raw":
            closing = text.find('"' + match["raw"], end)
            end = len(text) if closing < 0 else closing + 1 + len(match["raw"])
        yield kind, match.start(), end
        position = end


@lru_cache(maxsize=None)
def code_only(text: str) -> str:
    """Blank out comments and literals, keeping every other character in its place.

    The start of a block comment stays, so that a file which Verus reads can refuse it. One
    inside a single line is blanked if the line starts no item, or names a function before it,
    because it cannot hide where an item starts.
    """
    parts, last = [], 0
    for kind, start, end in tokens(text):
        edge = {"line": "", "block": "/*"}.get(kind, '"')
        if kind == "block" and "\n" not in text[start:end]:
            before, after = text[text.rfind("\n", 0, start) + 1 : start], text[end:].partition("\n")[0]
            if (before + after).strip() and not ITEM_WORD.search(
                FUNCTION_START.sub("", before) + " " + after
            ):
                edge = ""
        close = '"' if edge == '"' else ""
        blank = re.sub(r"[^\n]", " ", text[start + len(edge) : end - len(close)])
        parts += [text[last:start], edge, blank, close]
        last = end
    return "".join((*parts, text[last:]))


def without_comments(text: str) -> str:
    """Drop every comment, also one that shares its line with code."""
    for start, end in reversed(
        [(start, end) for kind, start, end in tokens(text) if kind in ("line", "block")]
    ):
        text = f"{text[:start]} {text[end:]}"
    return text


@lru_cache(maxsize=None)
def strip_comments(text: str) -> str:
    """Drop comment-only and blank lines, which cannot change a proof."""
    kept = (line.rstrip() for line in text.splitlines())
    return "\n".join(line for line in kept if line and not line.lstrip().startswith("//"))


def include_attributes(lines: list[str], start: int) -> int:
    """Move `start` up over attributes, past any blank or comment lines."""
    above = start - 1
    while above >= 0:
        line = lines[above].strip()
        if not line or line.startswith("//"):
            above -= 1
            continue
        first = above
        while first >= 0 and not lines[first].lstrip().startswith("#["):
            if lines[first].rstrip().endswith(("}", ";", "{")):
                return start
            first -= 1
        if first < 0:
            return start
        start, above = first, first - 1
    return start


def balanced(code: str, start: int) -> str:
    """Return the text from an opening bracket at `start` to the one that closes it."""
    depth = 0
    for end in range(start, len(code)):
        depth += (code[end] in "([{") - (code[end] in ")]}")
        if depth == 0:
            return code[start + 1 : end]
    return code[start + 1 :]


def line_of(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def top_level(text: str) -> list[str]:
    """Split at the commas that are not inside brackets."""
    parts, part, depth = [], "", 0
    for character in text:
        depth += (character in "([{") - (character in ")]}")
        if character == "," and depth == 0:
            parts.append(part)
            part = ""
        else:
            part += character
    return [part for part in (*parts, part) if part.strip()]


@lru_cache(maxsize=None)
def test_lines(text: str) -> frozenset[int]:
    """Return the line numbers, from 0, inside top-level `#[cfg(test)]` modules."""
    code, inside = code_only(text), set()
    for match in re.finditer(
        r"^#\[cfg\(test\)\][ ]*\n(?:#\[[^\]]*\][ ]*\n)*(?:pub(?:\(\w+\))? )?mod \w+ \{[ ]*$", code, re.M
    ):
        end = match.end() + len(balanced(code, code.rindex("{", 0, match.end())))
        # Anything else on the closing line would ship.
        closing = code[code.rfind("\n", 0, end) + 1 :].partition("\n")[0]
        if closing.rstrip() == "}":
            inside.update(range(line_of(code, match.start()) - 1, line_of(code, end)))
    return frozenset(inside)


@lru_cache(maxsize=None)
def extract(text: str, item: str) -> str | None:
    """Return a Rust item with its attributes, relying on rustfmt's layout.

    An item ends at the first closing brace with the item's own indentation. Write
    `impl Outer > fn inner` for a method whose name is not unique in the file.
    """
    outer, inside, item = item.rpartition(" > ")
    if inside:
        code = extract(text, outer)
        return extract(code, item) if code else None
    kind, _, name = item.partition(" ")
    lines = text.splitlines()
    pattern = re.compile(rf"^(\s*)(?:[\w():]+\s+)*{re.escape(kind)}\s+{re.escape(name)}\b")
    found = [(i, m) for i, line in enumerate(lines) if (m := pattern.match(line))]
    if not found:
        return None
    if len(found) > 1:
        # A test module may repeat a shipped name.
        tests = test_lines(text)
        found = [(i, m) for i, m in found if i not in tests] or found
    if len(found) > 1:
        raise MissingCode(f"'{item}' is ambiguous: {len(found)} matches")
    start, match = found[0]
    indent = match.group(1)
    end = start
    if not lines[start].endswith(("}", ";")):
        closing = re.compile(rf"^{indent}(}}.*|.*;)$")
        end = next(
            (
                i
                for i in range(start + 1, len(lines))
                if closing.match(lines[i]) and not lines[i].startswith(indent + " ")
            ),
            len(lines) - 1,
        )
    start = include_attributes(lines, start)
    return strip_comments("\n".join(lines[start : end + 1]))


def shipped_code(text: str) -> str:
    """Blank out comments, literals and test modules."""
    tests = test_lines(text)
    return "\n".join("" if number in tests else row for number, row in enumerate(code_only(text).split("\n")))


def imports(code: str) -> list[tuple[str, str]]:
    """Return each name that `use` brings in, with its full path."""
    return [found for tree in USE.findall(code) for found in use_paths(tree)]


def use_paths(tree: str) -> list[tuple[str, str]]:
    """Return each name in one `use`, with its full path."""

    def expand(prefix: str, tree: str) -> list[tuple[str, str]]:
        tree = tree.strip()
        if tree.endswith("}"):
            head, _, rest = tree[:-1].partition("{")
            return [
                found
                for part in top_level(rest)
                if part.strip()
                for found in expand(prefix + head.strip(), part)
            ]
        path, _, alias = re.sub(r"\s+", " ", tree).partition(" as ")
        path = (prefix + path).removesuffix("::self")
        return [(alias or path.rpartition("::")[2], path)]

    return expand("", tree)


@lru_cache(maxsize=None)
def definitions(text: str) -> tuple[tuple[str, str], ...]:
    """Return the kind and name of each type that shipped code can refer to by name."""
    code, tests, found = code_only(text), test_lines(text), []
    bodies = [
        (m.end(), m.end() + len(balanced(code, m.end() - 1)))
        for m in re.finditer(r"\b(?:fn|impl|trait)\b[^{;]*\{", code)
    ]
    for match in re.finditer(r"^\s*(?:pub(?:\([\w ]+\))? )?(struct|enum|union|type) (\w+)", code, re.M):
        begin = match.start(1)
        if line_of(code, begin) - 1 not in tests and not any(start <= begin < end for start, end in bodies):
            found.append((match[1], match[2]))
    return tuple(found)


@lru_cache(maxsize=None)
def field_types(code: str) -> set[str]:
    """Return the names of the types that a type definition mentions."""
    return {path.rpartition("::")[2] for path in type_paths(code)}


def type_paths(code: str) -> set[str]:
    """Return the types that a type definition mentions, as written there."""
    code = code_only(code)
    while attribute := re.search(r"#\[", code):
        end = attribute.end() + len(balanced(code, attribute.end() - 1)) + 1
        code = code[: attribute.start()] + code[end:]
    header = re.search(r"\b(struct|enum|union|type)\s+\w+\s*", code)
    if not header:
        return set()
    body, parameters = code[header.end() :], set()
    if body.startswith("<"):
        closing = re.search(r">\s*(?:[({=;]|where\b)", body)
        parameters = {part.split(":")[0].strip() for part in top_level(body[1 : closing.start()])}
        body = body[closing.start() + 1 :]
    if header[1] == "enum":
        body = re.sub(r"(?m)^\s+\w+(?=\s*(?:[({,=]|$))", "", body)
    words = re.findall(r"(?<!['\w:])((?:::\s*)?[A-Za-z_]\w*(?:\s*::\s*[A-Za-z_]\w*)*)\b(?!\s*:)", body)
    return {squeeze(word).removeprefix("::") for word in words} - NOT_A_TYPE - parameters


def squeeze(text: str) -> str:
    """Drop comments, white space, and the commas that rustfmt adds before a bracket."""
    return re.sub(r",(?=[)\]}])", "", "".join(without_comments(text).split()))
