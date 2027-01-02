#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors
"""Check that the proofs and tests reject deliberately broken versions of PPE.

A proof or a test that nothing can fail shows nothing. Each patch in a folder here breaks one
rule. Its first line, `Breaks:`, says what must reject it:

- the name of a test, which must fail
- a clause of a contract, which Verus must not be able to prove
- `listing:` and words that `check_trusted.py` must report

A version that does not compile, or that fails only something else, shows nothing and counts as
a problem. A patch that no longer applies must be updated.

All of them take about 20 minutes on 16 cores, and several gigabytes under target/ until the end,
so this does not run in CI. Name folders or patches to check only those.

Usage (from the repo root, after `make setup-verus`):

  python3 verification/broken/check.py [labels] [headers/some-patch.patch] [--workers 6]
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import Empty, SimpleQueue

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent / "verus"))

import check_trusted  # noqa: E402
import prove  # noqa: E402

BREAKS = re.compile(r"\ABreaks: (.+)")
CHANGED = re.compile(r"^(?:---|\+\+\+) [ab]/(\S+)", re.M)
TEST = re.compile(r"#\[(?:tokio::)?test\b[^\]]*\]\s*(?:(?:#\[[^\]]*\]|//[^\n]*)\s*)*(?:async )?fn (\w+)")
RESULT = re.compile(r"^test (?:\S+::)?(\w+)(?: - should panic)? \.\.\. (\w+)$", re.M)
UNPROVED = re.compile(
    r"^error: (?:postcondition not satisfied|precondition not satisfied|assertion failed"
    r"|(?:loop )?invariant not satisfied|possible (?:arithmetic|division|bit shift)"
    r"|decreases not satisfied|could not prove termination)",
    re.M,
)
CHECKER, CHECKER_FOLDER = prove.CHECKER[0], prove.CHECKER[1].relative_to(ROOT)
# The tests of the builtins need the features of the code they test.
TEST_FEATURES = {
    "praxis-policy-builtins": ["--features=jwt,oauth-introspection,basic,api-key,kubernetes-token-review,oauth,delegator-vault"]
}
# Verus stops at the second broken rule of a function unless told to go on.
MOST_ERRORS = ("--multiple-errors", "50")


def tests_by_name() -> dict[str, set[tuple[str, str]]]:
    """Return the package and the Cargo target that hold each test."""
    found = defaultdict(set)
    for crate in sorted((ROOT / "crates").iterdir()):
        manifest = crate / "Cargo.toml"
        if not manifest.is_file():
            continue
        package = tomllib.loads(manifest.read_text())["package"]["name"]
        for path in crate.rglob("*.rs"):
            kind, *rest = path.relative_to(crate).parts
            if kind in ("src", "tests"):
                target = "--lib" if kind == "src" else f"--test={rest[0].removesuffix('.rs')}"
                for name in TEST.findall(path.read_text()):
                    found[name].add((package, target))
    return found


def failed_clauses(output: str) -> list[str]:
    """Return the source that Verus quotes for each proof that failed."""
    blocks = [part for part in output.split("\n\n") if UNPROVED.search(part)]
    quoted = [re.findall(r"^\s*\d+\s*\|[\s/|]*(.*)", block, re.M) for block in blocks]
    return [" ".join(" ".join(lines).split()) for lines in quoted]


class Worker:
    """One copy of PPE with its own builds. Each patch is applied to it and undone."""

    def __init__(self, folder: Path, tests: dict[str, set[tuple[str, str]]]) -> None:
        self.folder, self.tests = folder, tests
        self.settings = prove.environment(folder / "verus")
        self.shipped, self.proved = folder / "shipped", folder / "proved"

    def copy(self, proved: bool) -> Path:
        """Return the copy for tests, or the one that Verus reads, and make it if needed."""
        copy = self.proved if proved else self.shipped
        if not copy.exists():
            if proved:
                prove.make_copy(copy, self.settings)
            else:
                ignore = shutil.ignore_patterns(".git", "target")
                shutil.copytree(ROOT, copy, ignore=ignore, copy_function=shutil.copy)
        return copy

    def check(self, patch: Path) -> str | None:
        """Return why this patch was not rejected as it should be, or nothing."""
        text = patch.read_text()
        intended = BREAKS.match(text)
        if not intended:
            return "has no `Breaks:` line"
        what, files = intended[1], sorted(set(CHANGED.findall(text)))
        is_contract = what not in self.tests and not what.startswith("listing: ")
        copy = self.copy(is_contract)
        before = {
            copy / file: (copy / file).read_bytes() if (copy / file).exists() else None for file in files
        }
        try:
            applied = subprocess.run(
                ["patch", "-p1", "-s", "-f", "-i", str(patch)], cwd=copy, capture_output=True, text=True
            )
            if applied.returncode:
                return f"does not apply: {applied.stdout.strip()}"
            if is_contract:
                return self.check_contract(copy, files, what)
            return self.check_listing(copy, what) if what not in self.tests else self.check_test(copy, what)
        finally:
            for path, content in before.items():
                for leftover in (".orig", ".rej"):
                    path.with_name(path.name + leftover).unlink(missing_ok=True)
                if content is None:
                    path.unlink(missing_ok=True)
                else:
                    path.write_bytes(content)

    def cargo(self, copy: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
        # Debug information does not change a result, and linking it takes most of the time.
        settings = {
            **os.environ,
            "CARGO_TARGET_DIR": str(self.folder / "tests"),
            "CARGO_PROFILE_DEV_DEBUG": "0",
        }
        return subprocess.run(["cargo", *arguments], cwd=copy, env=settings, capture_output=True, text=True)

    def check_test(self, copy: Path, name: str) -> str | None:
        output = ""
        for package, target in sorted(self.tests[name]):
            done = self.cargo(
                copy, "test", "--locked", "-p", package, *TEST_FEATURES.get(package, []), target, "--", name
            )
            results = [result for test, result in RESULT.findall(done.stdout) if test == name]
            if "FAILED" in results:
                return None
            output = done.stderr[-1500:] if not results else ""
        return f"`{name}` did not run:\n{output}" if output else f"`{name}` still passes"

    def check_listing(self, copy: Path, what: str) -> str | None:
        problems = check_trusted.check(copy)
        if not any(what.removeprefix("listing: ") in problem for problem in problems):
            return f"`check_trusted.py` reports {problems or 'nothing'}"
        built = self.cargo(copy, "check", "--locked", "-q", "-p", next(iter(prove.PACKAGES)))
        return f"does not compile:\n{built.stderr[-1500:]}" if built.returncode else None

    def check_contract(self, copy: Path, files: list[str], clause: str) -> str | None:
        crates = {CHECKER: (str(CHECKER_FOLDER), copy / CHECKER_FOLDER)}
        crates |= {package: (prove.crates_behind(copy, package)[0], copy) for package in prove.PACKAGES}
        for package, (place, folder) in crates.items():
            if any(file.startswith(f"{place}/") for file in files):
                run = prove.verify(package, folder, self.settings, *MOST_ERRORS)
                clauses = failed_clauses(run.output)
                if any(clause in found for found in clauses):
                    return None
                if clauses:
                    return f"failed, but not at `{clause}`: {clauses}"
                return (
                    "Verus still proves it"
                    if run.finished
                    else f"Verus did not finish:\n{run.output[-1500:]}"
                )
        return f"`{clause}` is not a test, and the patch changes no crate with contracts"


def chosen(names: list[str]) -> list[Path]:
    patches = []
    for name in names or ["."]:
        path = HERE / name
        found = sorted(path.rglob("*.patch")) if path.is_dir() else [path]
        if not found or not found[0].is_file():
            sys.exit(f"error: no broken version `{name}`")
        patches += found
    return list(dict.fromkeys(patches))


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("names", nargs="*", help="folders or patches here, all by default")
    parser.add_argument("--workers", type=int, default=6, help="how many to check at the same time")
    options = parser.parse_args()
    patches, tests = chosen(options.names), tests_by_name()
    queue: SimpleQueue[Path] = SimpleQueue()
    for patch in patches:
        queue.put(patch)

    def work(folder: Path) -> int:
        worker, rejected = Worker(folder, tests), 0
        while True:
            try:
                patch = queue.get_nowait()
            except Empty:
                return rejected
            problem = worker.check(patch)
            rejected += problem is None
            print(
                f"{patch.relative_to(HERE)}: {'rejected' if problem is None else f'NOT REJECTED: {problem}'}",
                flush=True,
            )

    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="broken-") as scratch:
        folders = [Path(scratch) / str(number) for number in range(min(options.workers, len(patches)))]
        for folder in folders:
            folder.mkdir()
        with ThreadPoolExecutor(len(folders)) as pool:
            rejected = sum(pool.map(work, folders))
    print(f"{rejected} of {len(patches)} broken versions rejected")
    return 0 if rejected == len(patches) else 1


if __name__ == "__main__":
    sys.exit(main())
