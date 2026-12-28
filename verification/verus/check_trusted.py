#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors
"""Check what a passing proof does not show.

- Everything that Verus believes without a proof is listed in `verification/trusted.toml`,
  with a test.
- Verus reads the same code that ships.
- Nothing in a request's extensions can change behind a shared pointer, and only the
  listed functions make or change the types that the proofs guard.
- The claims in `docs/dev/safety-invariants.md` name contracts, tests and files that exist.

It reads Rust as text and leans towards false alarms. A missed assumption would hide a gap,
while a false alarm costs a line in the list or a small rewrite.

Usage (from the repo root):

  python3 verification/verus/check_trusted.py
"""

from __future__ import annotations

import re
import sys
import tomllib
from functools import lru_cache
from pathlib import Path

from rust_text import (
    MissingCode,
    USE,
    balanced,
    code_only,
    definitions,
    extract,
    field_types,
    imports,
    line_of,
    shipped_code,
    squeeze,
    strip_comments,
    test_lines,
    top_level,
    type_paths,
    use_paths,
)

ROOT = Path(__file__).resolve().parents[2]
LISTING = "verification/trusted.toml"
CLAIMS = "docs/dev/safety-invariants.md"
# Verus constructs that are believed rather than proved. This is broad on purpose:
# a false match costs one line in trusted.toml, a missed one hides an assumption.
TRUSTED_CODE = re.compile(
    r"\bassume_specification\b|\bexternal_(?:body|derive|(?:fn|trait|type)_\w+)\b|#!?\[[^\]]*\bexternal_\w+|\baxiom\w*\b"
    r"|\b(?:verifier\s*(?:::|\()|verus_verify\s*\()[^\])]*\bexternal\b|\bno_decreases\w*\b|\w+_no_decreases_clause\b"
    # These state what an operator such as `==` does for a type, and Verus believes it.
    r"|\b\w+SpecImpl\b"
)
# Ordinary code may use these names, so they count only in a file that Verus reads.
TRUSTED_CALL = re.compile(r"\b(?:assume|admit)\w*\s*!?\s*[(\[]|\buse\b[^;]*\b(?:assume|admit)\w*")
MACRO_RULES = re.compile(r"\bmacro_rules!")
# A file that Verus reads has at least one of these.
READ_BY_VERUS = re.compile(r"\bverus|#!?\[[^\]]*\bverifier\s*(?:::|\()|\bvstd\b")
# A crate root that chooses modules by Cargo feature, with the features that the
# proofs turn on and the modules with contracts behind them. Verus does not read
# the rest of such a file.
CHOOSES_MODULES = {
    "crates/builtins/src/lib.rs": {
        "actor_chain": "_actor_chain",
        "shelf": "_shelf",
        "delegation_key": "_delegation_key",
        "fresh_proof": "_fresh_proof",
    }
}
SYNTAX = "#![cfg_attr(verus, feature(proc_macro_hygiene))]"
# Verus must read the code that ships, so a file that it reads may differ between
# builds only in these ways.
CONDITION = re.compile(r"\bcfg\w*!?\s*[(\[{]")
ALLOWED_CONDITION = re.compile(r"\bcfg\((?:test|not\(test\))\)")
PROOF_IMPORT = re.compile(
    r"use (?:(?:super::)?(?:update::)?proofs|vstd::prelude|vstd::std_specs)::(?:(?! as )[^;])*;"
)
PROOF_ITEM = re.compile(
    r"#\[cfg\(verus\)\]\s*(?:proof!|proof_decl!|verus!|(?:pub(?:\(\w+\))? )?mod (?:proofs|tracing|trusted);"
    rf"|{PROOF_IMPORT.pattern})"
    # Neither of these can change code that Verus reads.
    r"|#\[cfg\([^\]]*\)\]\s*(?:compile_error!|pub mod (?:(?:fault|http)_testing|test_util);)"
)
PROOF_ATTRIBUTE = re.compile(
    r"cfg_attr\(verus,(?:vstd::prelude::)?(?:verus_spec\(.*\)|verus_verify(?:\(external_derive\))?|feature\([\w,]+\)),?\)",
    re.S,
)
# A macro can differ between builds or bring in code from elsewhere. These cannot.
MACRO = re.compile(r"\b((?:\w+::)*\w+)\s*!\s*[(\[{]")
ALLOWED_MACROS = set(
    "assert assert_eq assert_ne compile_error format matches panic proof proof_decl unreachable vec verus write".split()
)
KEYWORDS = {"else", "if", "in", "match", "return", "while"}
# `r#name` is the same name as `name`, but the patterns here would not match it.
RAW_NAME = re.compile(r"\br#\w+")
# Any other glob could bring in a macro or type under a name that is trusted here.
KNOWN_GLOBS = {"proofs::*", "super::proofs::*", "vstd::prelude::*"}
OTHER_FILE = re.compile(r"#\s*\[\s*path\b")
ELSEWHERE = re.compile(r"#\s*!?\s*\[[^\]]*\bpath\s*=|\binclude\s*!")
LOG_MACROS = {"debug", "error", "event", "info", "span", "trace", "warn"}
# A field before the message may have a dotted name. After it, `a.b = c` would be an assignment.
LOG_FIELD = re.compile(r"[\w.]+\s*(?:=(?!=)|:(?!:))\s*")
LOG_ARGUMENT = re.compile(r"\w+\s*=(?!=)\s*")
# Methods of the standard library that read a value and cannot fail.
READS = set(
    "as_bytes as_deref as_ref as_str chars cloned contains contains_key copied ends_with first flatten get is_empty "
    "is_err is_none is_none_or is_ok is_some is_some_and iter keys last len map map_or max min starts_with unwrap_or "
    "unwrap_or_default values".split()
)
COMPARISON = re.compile(r"[=!<>]=")
# What could change something, fail, or leave the function.
ACTS = re.compile(
    r"[={}\[\];+^/-]|\w\s*!|[\w)]\s*[*%?]"
    r"|\b(?:async|await|break|const|continue|else|for|if|loop|match|move|mut|return|unsafe|while|yield)\b"
)
# These call what they are given, so it must be written out where the scan can read it.
CALLERS = re.compile(r"\.\s*(?:is_none_or|is_some_and|map|map_or)\s*\(")
METHOD = re.compile(r"\bfn\s+(?:r#)?(\w+)")
# A function that takes `self` by a shared reference, or not at all. `self` alone could be a `&mut`.
ONLY_LOOKS = re.compile(r"\s*\(\s*(?:&\s*(?:'\w+\s+)?self\s*[,)]|\)|(?!(?:mut|self)\b)\w+\s*:)")
# A call whose name the scan cannot read, such as `(self.hook)(x)`.
UNNAMED_CALL = re.compile(r"[)>\]]\s*\(")
UNPROVED = re.compile(r"\b(?:admit|assume)(?!_specification)\w*\s*!?\s*[(\[{]")
UNPROVED_NAME = re.compile(r"\b(?:admit|assume)(?!_specification)\w*\b")
BELIEVED = re.compile(r"\baxiom\s+fn\b|\bassume_specification\b|\bexternal_body\b")
CALL = re.compile(r"(\.\s*)?(\w+)\s*(?:::\s*<[^()]*>\s*)?\(")
EXPORT = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+use\s+([^;]*);")
LOG_LINE = re.compile(r"\b(?:debug|error|event|info|span|trace|warn)!\s*[(\[{]")
SHARED = re.compile(r"\b(?:\w*Cell|Mutex|RwLock|Atomic\w+|\w*Lock|dyn)\b|\*\s*(?:mut|const)\b")
# What could give a file another function, or a function that the scan does not see.
UNREADABLE = re.compile(
    r"#!?\s*\[|\bfn\s*\(|\|\s*\w*\s*\||\b(?:const|dyn|extern|include|macro_rules|mod|static|type|union|unsafe)\b|\b(?!verus\b)\w+!(?!=)"
)
# These modules exist only for Verus.
PROOF_MODULES = {"proofs.rs", "tracing.rs", "trusted.rs"}
# The one module where Verus may believe a contract about code that ships. Each must be listed.
PLUMBING = "plumbing.rs"
BELIEVED_BODY = "#[cfg_attr(verus, verus_verify(external_body))]"
# Names in proof-only code that the code around it could pick up instead of its own.
ITEM = re.compile(
    r"\b(?:const|enum|macro|mod|static|struct|trait|type|union)\s+\w+|\bpub(?:\([^)]*\))?\s+use\b"
)
ALLOWED_ITEM = re.compile(r"pub\(super\) use crate::extensions::DelegationKey;")
GHOST = re.compile(r"\b(?:spec|proof|axiom)\b")
# How the claims name a file, a test, and a function with a contract. `*` stands for any text.
CLAIMED_PATH = re.compile(r"`((?:crates|docs|tests|verification)/[^`*\s]+)`")
CLAIMED_TEST = re.compile(r"`([a-z][a-z0-9*]*(?:_[a-z0-9*]+){3,})`")
CONTRACT = re.compile(r"verus_spec\(|^\s*ensures\b", re.M)
CLAIMED_PROOF = re.compile(r"Proved: `([^`]+)` in `([^`]+)`")
SPEC_FUNCTION = re.compile(r"\bspec(?:\s*\(\s*checked\s*\))?\s+fn\s+(\w+)")


def resolve(root: Path, reference: str) -> tuple[Path, str]:
    """Split `path#item` into a file and an optional item."""
    path, _, item = reference.partition("#")
    return root / path, item


def read_code(root: Path, reference: str) -> str:
    path, item = resolve(root, reference)
    if not path.is_file():
        raise MissingCode(f"{reference}: file not found")
    text = path.read_text()
    if not item:
        return strip_comments(text)
    code = extract(text, item)
    if code is None:
        raise MissingCode(f"{reference}: '{item}' not found")
    return code


def rust_files(root: Path, folder: str) -> list[str]:
    """Return each Rust file in this folder, by its path from the root."""
    path, _ = resolve(root, folder)
    return [f"{folder}/{file.relative_to(path)}" for file in sorted(path.rglob("*.rs"))]


def is_read(path: Path) -> bool:
    """Whether Verus reads this file."""
    if path.suffix != ".rs":
        return False
    text = path.read_text()
    if path.as_posix().endswith(tuple(CHOOSES_MODULES)):
        text = text.replace(SYNTAX, "", 1)
    lines, tests = text.split("\n"), test_lines(text)
    return bool(
        READ_BY_VERUS.search(
            strip_comments("\n".join(line for i, line in enumerate(lines) if i not in tests))
        )
    )


@lru_cache(maxsize=None)
def hidden_lines(code: str) -> dict[int, str]:
    """Return the lines where Verus may read something other than the code that ships, with the reason."""
    found = {match.start(): "this module comes from another file" for match in OTHER_FILE.finditer(code)}
    found |= {match.start(): "write this comment with `//`" for match in re.finditer(r"/\*", code)}
    found |= {match.start(): "write this name without `r#`" for match in RAW_NAME.finditer(code)}
    for match in MACRO.finditer(code):
        is_log = (
            LOG_LINE.match(code, match.start(1))
            or re.match(r"tracing::", match[1])
            and LOG_LINE.search(match[0])
        )
        if (
            match[1] not in ALLOWED_MACROS | KEYWORDS
            and not is_log
            and not CONDITION.match(code, match.start(1))
        ):
            found[match.start()] = f"`{match[1]}!` is not one of the macros allowed here"
    for match in CONDITION.finditer(code):
        whole = match[0] + balanced(code, match.end() - 1) + ")"
        if whole.startswith("cfg_attr"):
            allowed = (
                PROOF_ATTRIBUTE.fullmatch(squeeze(whole)) and len(top_level(whole[len(match[0]) : -1])) == 2
            )
        else:
            allowed = ALLOWED_CONDITION.fullmatch(whole) or PROOF_ITEM.match(code, match.start() - 2)
        if not allowed:
            found[match.start()] = "code here may not depend on a build setting"
    for position, value in log_values(code):
        if not only_reads(value):
            found[position] = "a log line may only read values, because Verus does not see it"
    for match in USE.finditer(code):
        for name, source in use_paths(match[1]):
            if name == "*" and source not in KNOWN_GLOBS:
                found[match.start()] = "import each name on its own, because `*` can hide which one is used"
            if name in ALLOWED_MACROS | LOG_MACROS and source.partition("::")[0] not in (
                "std",
                "core",
                "alloc",
                "tracing",
                "vstd",
            ):
                found[match.start()] = f"another `{name}` hides the usual macro"
    return {line_of(code, position): reason for position, reason in found.items()}


def changing_methods(code: str) -> set[str]:
    """Return the names of the methods that may change the value they are called on.

    Any form that is not plainly harmless counts, such as one with type parameters.
    """
    return {method[1] for method in METHOD.finditer(code) if not ONLY_LOOKS.match(code, method.end())}


def log_values(code: str) -> list[tuple[int, str]]:
    """Return each value that a log line shows, with the line's position."""
    found = []
    for match in LOG_LINE.finditer(code):
        message = False
        for argument in map(str.strip, top_level(balanced(code, match.end() - 1))):
            name = (LOG_ARGUMENT if message else LOG_FIELD).match(argument)
            found.append((match.start(), argument[name.end() if name else 0 :]))
            message |= argument.startswith('"')
    return found


def only_reads(value: str) -> bool:
    """Whether a value in a log line changes nothing and always gives a result.

    It may name values, compare them, and call the methods in `READS`. `value` has blanked literals.
    """
    given = [top_level(balanced(value, call.end() - 1)) for call in CALLERS.finditer(value)]
    # A shift can fail, and `>>=` is not a comparison.
    if (
        "<<" in value
        or ">>" in value
        or UNNAMED_CALL.search(value)
        or not all(what and what[-1].strip().startswith("|") for what in given)
    ):
        return False
    value = COMPARISON.sub(" , ", re.sub(r"^[?%]", "", value.strip()))
    return (
        bool(value)
        and not ACTS.search(value)
        and all(call[1] and call[2] in READS for call in CALL.finditer(value))
    )


def proof_only_lines(path: Path, code: str) -> set[int]:
    """Return the lines where proof-only code defines something that shipped code could use.

    Only Verus sees such an item, so it could stand in for the one that ships.
    """
    found, outside = set(), code
    for block in re.finditer(r"(#\[cfg\(verus\)\]\s*)?\bverus!\s*\{", code):
        inside = balanced(code, block.end() - 1)
        if block[1] or path.name in PROOF_MODULES:
            found |= {block.end() + position for position in usable_items(inside)}
        if path.name not in PROOF_MODULES:
            # Even a private import here would change what the code around it means.
            # `broadcast use` brings in facts, which are proved or listed, and no names.
            uses = (
                block.end() + match.start()
                for match in USE.finditer(inside)
                if not re.search(r"\bbroadcast\s+$", inside[: match.start()])
            )
            found |= {position for position in uses if not PROOF_IMPORT.match(code, position)}
        blank = re.sub(r"[^\n]", " ", code[block.start() : block.end() + len(inside) + 1])
        outside = outside[: block.start()] + blank + outside[block.start() + len(blank) :]
    if path.name in PROOF_MODULES:
        found |= usable_items(outside)
    return {line_of(code, position) for position in found}


def usable_items(code: str) -> set[int]:
    """Return where this code defines a function that runs, or another item that it exports."""
    found = set()
    for match in re.finditer(r"\bfn\s+\w+", code):
        before = re.split(r"[;{}\]]", code[: match.start()])[-1]
        body = re.compile(r"[;{]").search(code, match.end())
        if not GHOST.search(before) and body and body[0] == "{":
            found.add(match.start())
    for match in ITEM.finditer(code):
        before = code[: match.start()]
        if before.count("{") == before.count("}") and not ALLOWED_ITEM.match(code, match.start()):
            found.add(match.start())
    return found


def suspect_lines(path: Path) -> dict[int, str]:
    """Return the lines with a trusted construct, or with code that Verus may read differently.

    Each comes with the reason. The words that only Verus uses count in every file, in case
    this misjudges which files Verus reads.
    """
    code = code_only(path.read_text())
    believed = {
        line_of(code, match.start()): "this is believed without proof"
        for match in TRUSTED_CODE.finditer(code)
    }
    if path.name not in PROOF_MODULES and not is_read(path):
        return believed
    believed |= {
        line_of(code, match.start()): "this is believed without proof"
        for match in TRUSTED_CALL.finditer(code)
    }
    believed |= {line_of(code, match.start()): "this defines a macro" for match in MACRO_RULES.finditer(code)}
    if not is_read(path):
        return believed
    shadows = dict.fromkeys(
        proof_only_lines(path, code), "only Verus sees this item, so it could stand in for one that ships"
    )
    return shadows | hidden_lines(code) | believed


def is_always_built(parent: Path, name: str, feature: str | None) -> bool:
    """Whether this file declares the module once, and only behind this feature if one is given."""
    code = strip_comments(parent.read_text())
    if len(re.findall(rf"\bmod\s+{name}\b", code_only(code))) != 1:
        return False
    declared = re.search(rf"^(?:pub(?:\([^)]*\))? )?mod {name};", code, re.M)
    if not declared:
        return False
    before = code[: declared.start()].rstrip()
    if feature:
        gate = f'#[cfg(feature = "{feature}")]'
        if not before.endswith(gate):
            return False
        before = before.removesuffix(gate).rstrip()
    # Anything else that applies to the module would stand here, or around it.
    plain = not before or before[-1] in ";}" or before.split("\n")[-1].startswith("#![")
    outside = code_only(before)
    return plain and all(outside.count(left) == outside.count(right) for left, right in ("()", "[]", "{}"))


def left_out(root: Path, file: str) -> str | None:
    """Return the file that may leave this one out of the proofs, if there is one."""
    path, _ = resolve(root, file)
    while path.stem != "lib":
        name, folder = (
            (path.parent.name, path.parent.parent) if path.stem == "mod" else (path.stem, path.parent)
        )
        parents = (folder / "lib.rs", folder / "mod.rs", folder.with_suffix(".rs"))
        parent = next((place for place in parents if place.is_file() and place != path), None)
        if not parent:
            return None
        place = next((root for root in CHOOSES_MODULES if parent.as_posix().endswith(root)), None)
        # A file that Verus reads may not depend on the build at all, which is checked elsewhere.
        if (place or not is_read(parent)) and not is_always_built(
            parent, name, CHOOSES_MODULES.get(place, {}).get(name)
        ):
            return f"{parent.name}, which declares `{name}`"
        path = parent
    return None


def trusted_blocks(path: Path) -> dict[int, str]:
    """Return each run of non-blank lines that has a suspect line, by its first line."""
    text = path.read_text()
    tests, suspect = test_lines(text), suspect_lines(path)
    blocks, current, begin = {}, [], 0
    for number, line in enumerate([*text.split("\n"), ""], 1):
        if line.strip() and number - 1 not in tests:
            begin = begin if current else number
            current.append(line)
            continue
        if current and suspect.keys() & set(range(begin, number)):
            blocks[begin] = strip_comments("\n".join(current))
        current = []
    return blocks


def check_unlisted(root: Path, listing: dict) -> list[str]:
    """Trusted code, and code that Verus may read differently, must be listed once."""
    problems, meanings, changing, logged = [], {}, {}, []
    proof_files: set[str] = set()
    for folder in listing.get("proof_folders", []):
        for file in rust_files(root, folder):
            path, _ = resolve(root, file)
            code = code_only(path.read_text())
            changing |= {name: file for name in changing_methods(code) if name in READS}
            if is_read(path):
                proof_files.add(file)
                if parent := left_out(root, file):
                    problems.append(f"{file}: a build may leave this file out, see {parent}")
                logged += [
                    (file, line_of(code, position), call[2])
                    for position, value in log_values(code)
                    for call in CALL.finditer(value)
                ]
            elif "/src/" in f"/{file}" and (found := ELSEWHERE.search(shipped_code(path.read_text()))):
                problems.append(
                    f"{file}: `{found[0]}` could make Verus read a file that the scan does not see"
                )
            for name in re.findall(r"\bmacro_rules!\s*(\w+)", code_only(path.read_text())):
                if name in ALLOWED_MACROS | LOG_MACROS:
                    problems.append(f"{file}: a macro named '{name}' could replace the usual one")
    for file, line, name in logged:
        if name in changing:
            problems.append(
                f"{file}:{line}: a log line may not call `{name}`, because {changing[name]} has one that changes its value"
            )
    for reference in sorted(proof_files):
        path, _ = resolve(root, reference)
        for name in SPEC_FUNCTION.findall(strip_comments(path.read_text())):
            meanings.setdefault(name, []).append(reference)
        entries = [entry for entry in listing.get("trusted", {}).values() if entry.get("file") == reference]
        for line, block in trusted_blocks(path).items():
            owners = sum(any(text in block for text in entry.get("matches", [])) for entry in entries)
            named = sum(text in block for entry in entries for text in entry.get("matches", []))
            texts = [text for entry in entries for text in entry.get("matches", [])]
            calls = list(UNPROVED.finditer(code_only(block)))
            inside = [balanced(block, call.end() - 1) for call in calls]
            # A name that is not called could be an import under another name.
            uncalled = len(UNPROVED_NAME.findall(code_only(block))) > len(calls)
            if owners == 1 and (uncalled or not all(any(text in what for text in texts) for what in inside)):
                problems.append(
                    f"{reference}:{line}: an `assume` or `admit` stands beside what is listed, but is not listed itself"
                )
            if owners == 1 and (believed := len(BELIEVED.findall(code_only(block)))) > named:
                problems.append(
                    f"{reference}:{line}: {believed} things here are believed without proof, but only {named} listed"
                )
            rows = path.read_text().split("\n")
            end = next(
                number
                for number in range(line, len(rows) + 1)
                if not "".join(rows[number : number + 1]).strip()
            )
            reasons = {
                number: reason for number, reason in suspect_lines(path).items() if line <= number <= end
            }
            # Listing what is believed does not also allow code that depends on the build.
            hidden = {} if path.name in PROOF_MODULES else hidden_lines(code_only(path.read_text()))
            if path.name == PLUMBING:
                hidden = {
                    number: reason
                    for number, reason in hidden.items()
                    if rows[number - 1].strip() != BELIEVED_BODY
                }
            if owners == 1:
                reasons = {number: reason for number, reason in reasons.items() if number in hidden}
            if reasons:
                suspect = min(reasons)
                what = (
                    "this is not allowed here"
                    if suspect in hidden
                    else f"trusted code is listed {owners} times, not once"
                )
                problems.append(
                    f"{reference}:{suspect}: {what}: {rows[suspect - 1].strip()} ({reasons[suspect]})"
                )
    problems += [
        f"spec function '{name}' is defined in {' and '.join(files)}"
        for name, files in meanings.items()
        if len(files) > 1
    ]
    return problems


def defined_types(root: Path, trusted: dict) -> dict[str, list[str]]:
    """Return where each type in the listed folders is defined."""
    defined: dict[str, list[str]] = {}
    for folder in trusted.get("types", []):
        for file in rust_files(root, folder):
            for kind, name in definitions(resolve(root, file)[0].read_text()):
                defined.setdefault(name, []).append(f"{file}#{kind} {name}")
    return defined


def types_behind(root: Path, trusted: dict, references: list[str]) -> dict[str, str]:
    """Return the code of every type that these items are made of, by reference.

    An assumption about a type is also one about the types of its fields.
    """
    defined = defined_types(root, trusted)
    for service in trusted.get("services", []):
        defined.pop(service, None)
    found, pending = {}, [read_code(root, reference) for reference in references]
    while pending:
        code = pending.pop()
        for name in sorted((field_types(code) or set(re.findall(r"\w+", code_only(code)))) & defined.keys()):
            for reference in defined[name]:
                if reference not in found:
                    found[reference] = read_code(root, reference)
                    pending.append(found[reference])
    return found


def may_replace(path: Path, glob: str, names: set[str]) -> bool:
    """Whether this glob import could bring in one of these names, or cannot be followed."""
    if glob in KNOWN_GLOBS:
        return False
    sibling = re.fullmatch(r"super::(\w+)::\*", glob)
    target = path.parent / f"{sibling[1]}.rs" if sibling and path.stem != "mod" else None
    if not target or not target.is_file():
        return True
    code = shipped_code(target.read_text())
    given = {name for name, _ in imports(code)} | set(
        re.findall(r"\b(?:enum|macro_rules!|struct|trait|type|union)\s+(\w+)", code)
    )
    return (
        bool(given & names - {name for name, source in imports(code) if source.startswith("std::")})
        or "*" in given
    )


def outside_path(path: str, code: str, found: list[tuple[str, str]]) -> str | None:
    """Return the full path of a name from another crate, or nothing for one from this crate."""
    first, separator, rest = path.partition("::")
    full = dict(found).get(first, first) + separator + rest
    root = full.partition("::")[0]
    if "::" not in full or root in ("crate", "self", "super", "Self") or re.search(rf"\bmod {root}\b", code):
        return None
    return full


def check_exports(root: Path, folders: list[str], known: set[str], outside: dict[str, str]) -> list[str]:
    """No module may pass on another type under the name of one that was reviewed."""
    problems = []
    for file in (file for folder in folders for file in rust_files(root, folder)):
        code = shipped_code(resolve(root, file)[0].read_text()).replace("r#", "")
        for name, path in (found for tree in EXPORT.findall(code) for found in use_paths(tree)):
            full = outside_path(path, code, [])
            if name == "*" and full:
                problems.append(f"{file}: '{path}' could replace a type's name")
            elif name in {*known, *outside} and full and full != outside.get(name):
                problems.append(
                    f"{file}: '{name}' is exported from `{path}`, but it is also the name of a type in a slot"
                )
            elif name in known and not full and path.rpartition("::")[2] != name:
                problems.append(f"{file}: '{name}' is another name for `{path}`")
    return problems


def check_imports(root: Path, types: dict[str, str], outside: dict[str, str], known: set[str]) -> list[str]:
    """A type's name must mean the type that was reviewed, not another with that name."""
    problems = []
    local = known - set(outside)
    for file in sorted({reference.partition("#")[0] for reference in types}):
        code = shipped_code(resolve(root, file)[0].read_text())
        found = imports(code)
        if raw := RAW_NAME.search(code):
            problems.append(f"{file}: write `{raw[0]}` without `r#`")
        used = {
            path
            for reference in types
            if reference.startswith(f"{file}#")
            for path in type_paths(types[reference])
        }
        for path in sorted(used):
            name = path.rpartition("::")[2]
            if name not in outside:
                if name in known and (full := outside_path(path, code, found)):
                    problems.append(f"{file}: `{full}` is defined elsewhere and is not in outside_types")
                continue
            if "::" in path and path != outside[name]:
                problems.append(f"{file}: `{path}` is not `{outside[name] or name}`")
            elif path == name and outside[name] and name not in dict(found):
                problems.append(f"{file}: '{name}' has no import of its own")
        for name, path in found:
            if name == "*" and may_replace(resolve(root, file)[0], path, set(outside)):
                problems.append(f"{file}: '{path}' could replace a type's name")
            if name in outside and path != outside[name]:
                problems.append(
                    f"{file}: '{name}' is imported from `{path}`, not `{outside[name] or 'nowhere'}`"
                )
            elif name in local and path.rpartition("::")[2] != name:
                problems.append(f"{file}: '{name}' is another name for `{path}`")
    return problems


def check_shared(root: Path, trusted: dict) -> list[str]:
    """A slot that changes behind its pointer would change without an update."""
    slots = trusted.get("slots", [])
    try:
        types = types_behind(root, trusted, slots) | {slot: read_code(root, slot) for slot in slots}
    except MissingCode as error:
        return [f"slots cannot be checked: {error}"]
    known = {reference.rpartition(" ")[2] for reference in types}
    known |= {*trusted.get("services", []), *trusted.get("outside_types", {})}
    problems, unknown = [], {}
    for reference, code in types.items():
        if SHARED.search(code_only(code)):
            problems.append(f"{reference}: can change behind a shared pointer")
        for name in field_types(code) - known:
            unknown.setdefault(name, reference)
    problems += check_imports(root, types, trusted.get("outside_types", {}), known)
    problems += check_exports(root, trusted.get("types", []), known, trusted.get("outside_types", {}))
    return problems + [
        f"{unknown[name]}: '{name}' is defined elsewhere and is not in outside_types"
        for name in sorted(unknown)
    ]


def check_writer(root: Path, writer: dict) -> list[str]:
    """Only the listed functions may change a type, and only one statement may make a value of it.

    The type has one private field and a file of its own, so Rust keeps every other file from
    its content. The scan allows nothing in that file that it cannot read, and checks that no
    other file makes a value from scratch.
    """
    home, item = resolve(root, writer["type"])
    name = item.rpartition(" ")[2]
    word = re.compile(rf"\b{name}\b")
    code = shipped_code(home.read_text())
    problems = []
    field = re.search(rf"\bstruct {name}\((\w+)\);", code)
    if not field:
        problems.append(f"{home.name}: `{name}` must have one private field")
    code = code.replace(f"type Target = {field[1]};" if field else "", "", 1)
    functions = METHOD.findall(re.sub(r"\bspec fn \w+", "", code))
    for other in sorted({*functions, *writer["functions"]}):
        if (count := functions.count(other)) != writer["functions"].count(other):
            problems.append(
                f"{home.name}: `{other}` is defined {count} times, but listed {writer['functions'].count(other)} times"
            )
    if found := UNREADABLE.search(re.sub(r"#\[cfg(?:_attr)?\(verus\b", "", code)):
        problems.append(
            f"{home.name}: `{found[0].strip()}` is not allowed in this file, because it could hide another way to change `{name}`"
        )
    if home.with_suffix("").exists():
        problems.append(f"{home.name}: its child modules could change `{name}`")
    made = 0
    maker = code_only(read_code(root, writer["made_in"]))
    make = re.compile(rf"^(?: {{4}}| {{8}})let mut \w+ = {name}::new\(\w+\);$", re.M)
    crate = next(folder for folder in home.parents if folder.name == "src")
    for path in sorted(crate.rglob("*.rs")):
        text = path.read_text()
        if path == home or not word.search(text) or path.parent == home.parent and path.name in PROOF_MODULES:
            continue
        rest = USE.sub(
            lambda use: use[0] if re.search(rf"\b{name}\s+as\b", use[0]) else "", shipped_code(text)
        )
        made += len(make.findall(rest))
        rest = re.sub(rf"&(?:mut )?{name}\b(?!\s*::)", "", make.sub("", rest))
        if word.search(rest):
            problems.append(f"{path.relative_to(crate)}: uses `{name}` in a way that the scan cannot follow")
    if made != 1 or len(make.findall(maker)) != 1:
        problems.append(f"`{name}` must be made once, by one plain statement of {writer['made_in']}")
    return problems


def check_maker(root: Path, maker: dict) -> list[str]:
    """Only the listed functions may make a value of a type.

    The type has one private field, which only its `new` fills in, so other files need `new`.
    Other crates cannot call it.
    Elsewhere the scan allows the type's name in imports, as `Option<T>` and as `&T`.
    """
    home, item = resolve(root, maker["type"])
    name = item.rpartition(" ")[2]
    word = re.compile(rf"\b{name}\b")
    crate = next(folder for folder in home.parents if folder.name == "src")
    code = shipped_code(home.read_text())
    problems = []
    field = re.search(rf"\bstruct {name} \{{\s*(\w+): [^,}}]+,?\s*\}}", code)
    if not field or len(re.findall(rf"\b{field[1]}\b", code)) != 2 or re.search(r"(?<!\bfn )\bnew\b", code):
        problems.append(
            f"{home.name}: `{name}` must have one private field, and only its `new` may fill it in"
        )
    if not re.search(rf"\bimpl {name} \{{\s*pub\(crate\) fn new\(\)", code):
        problems.append(f"{home.name}: `{name}` is made by a function that is not `pub(crate) fn new()`")
    if re.search(rf"\b(?:type|use)\b[^;]*\b{name}\b", code):
        problems.append(f"{home.name}: `{name}` is given a second name")
    traits = re.findall(rf"\bimpl\b([^{{;]*?)\s+for {name}\b", code)
    if ".." in code or any(not trait.endswith("fmt::Debug") for trait in traits):
        problems.append(f"{home.name}: `{name}` is made by copying, or has a trait that could make one")
    if (
        re.search(rf"#\[derive[^\]]*\]\s*(?:#\[[^\]]*\]\s*)*pub struct {name}\b", code)
        or home.with_suffix("").exists()
    ):
        problems.append(f"{home.name}: `{name}` may have no derived code, and its file no child modules")
    found = set()
    proofs = home.parent / "update"
    for path in sorted(crate.rglob("*.rs")):
        if (
            path == home
            or not word.search(text := path.read_text())
            or path.name in PROOF_MODULES
            and path.parent == proofs
        ):
            continue
        rest = strip_comments(shipped_code(text))
        for reference in maker["functions"]:
            place, function = resolve(root, reference)
            if place == path and (body := extract(rest, function)) and f"{name}::new" in body:
                rest = rest.replace(body, body.replace(f"{name}::new", ""), 1)
                found.add(reference)
        rest = USE.sub(lambda use: use[0] if re.search(rf"\b{name}\s+as\b", use[0]) else "", rest)
        rest = re.sub(rf"\bOption<&?{name}>|&{name}\b(?!\s*::)", "", rest)
        if word.search(rest):
            problems.append(
                f"{path.relative_to(crate)}: `{name}` is made or used in a place that the claim does not list"
            )
    problems += [
        f"{reference} makes no `{name}`" for reference in maker["functions"] if reference not in found
    ]
    return problems


def check_listing(root: Path, listing: dict) -> list[str]:
    """Each entry must describe code that is there, and name a test that exists."""
    problems = []
    for name, entry in listing.get("trusted", {}).items():
        if missing := [field for field in ("statement", "file", "matches", "test") if not entry.get(field)]:
            problems.append(f"`{name}`: missing {', '.join(missing)}")
            continue
        path, _ = resolve(root, entry["file"])
        if not path.is_file():
            problems.append(f"`{name}`: {entry['file']} not found")
            continue
        blocks = trusted_blocks(path).values()
        for text in entry["matches"]:
            if (count := sum(text in block for block in blocks)) != 1:
                problems.append(f"`{name}`: `{text}` matches {count} trusted blocks, not 1")
        try:
            if "#[test]" not in read_code(root, entry["test"]):
                problems.append(f"`{name}`: {entry['test']} is not a test")
        except MissingCode as error:
            problems.append(f"`{name}`: {error}")
    return problems


def check_claims(root: Path) -> list[str]:
    """Each contract, test and file that the claims name must exist."""
    text = (root / CLAIMS).read_text()
    code = "\n".join(path.read_text() for path in sorted((root / "crates").rglob("*.rs")))
    functions = set(METHOD.findall(code))
    problems = [
        f"{CLAIMS}: no file `{path}`"
        for path in sorted(set(CLAIMED_PATH.findall(text)))
        if not (root / path).exists()
    ]
    for name in sorted(set(CLAIMED_TEST.findall(text))):
        pattern = re.compile(name.replace("*", r"\w*"))
        if not any(map(pattern.fullmatch, functions)):
            problems.append(f"{CLAIMS}: no function `{name}`")
    for function, file in CLAIMED_PROOF.findall(" ".join(text.split())):
        try:
            if not CONTRACT.search(read_code(root, f"{file}#{function}")):
                problems.append(f"{CLAIMS}: `{function}` in {file} has no contract")
        except MissingCode as error:
            problems.append(f"{CLAIMS}: {error}")
    return problems


def check(root: Path) -> list[str]:
    listing = tomllib.loads((root / LISTING).read_text())
    problems = check_listing(root, listing) + check_unlisted(root, listing) + check_shared(root, listing)
    try:
        for writer in listing.get("only_writer", []):
            problems += check_writer(root, writer)
        for maker in listing.get("only_maker", []):
            problems += check_maker(root, maker)
    except MissingCode as error:
        problems.append(str(error))
    return problems + check_claims(root)


def main() -> int:
    problems = check(ROOT)
    for problem in problems:
        print(problem)
    if problems:
        print(f"\nWhat the proofs trust is not as listed. See {LISTING} and verification/README.md.")
        return 1
    print("Everything that the proofs trust is listed, with a test.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
