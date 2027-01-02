#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors
"""Prove the contracts in `ppe-core`, `ppe-apl-core`, `builtins` and the dispatch checker.

First it checks that everything the proofs trust is listed, see `check_trusted.py`.

The proofs of the crates run on a copy. Verus's library cannot be a dependency here, because
`regorus` pins another version of it and a workspace can hold only one. The copy holds only the
crates with contracts and those behind them, without `regorus`, so it has room for the library.

Exit codes: 0, every contract holds. 1, a contract is not proved, or something that the
proofs trust is not listed. 2, Verus could not read the code, which says nothing about the
contracts.

Usage (from the repo root, after `make setup-verus`):

  python3 verification/verus/prove.py
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import NamedTuple

import check_trusted

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
# The crates with contracts, and the features that the proofs need. Each has
# `[package.metadata.verus]` in its manifest.
PACKAGES = {
    "praxis-policy-core": (),
    "praxis-policy-apl-core": (),
    "praxis-policy-builtins": sorted(
        set(check_trusted.CHOOSES_MODULES["crates/builtins/src/lib.rs"].values())
    ),
}
# An optional dependency of the builtins that pins another version of the library. No proof is
# about the one feature that needs it.
CONFLICT = re.compile(r"^regorus = \{.*?^\] \}\n", re.M | re.S)
# This one has a workspace and a lock file of its own, with the library in it.
CHECKER = ("dispatch-checker", ROOT / "verification" / "dispatch-checker")
LOCK = HERE / "verus.lock"
TOOLS = Path(os.environ.get("VERUS_TOOLS", ROOT / "target" / "verus-tools"))
BUILD = ROOT / "target" / "verus"
LIBRARY = re.compile(r'^name = "(?:vstd|verus_\w+)"', re.M)
HOLDS, NOT_PROVED, UNREADABLE = 0, 1, 2


class Run(NamedTuple):
    proved: int
    failed: int
    finished: bool
    output: str


def crates_behind(folder: Path, package: str) -> list[str]:
    """Return the folder of a workspace package, then of each one it depends on."""
    entries = tomllib.loads((folder / "Cargo.toml").read_text())["workspace"]["dependencies"]
    places = {
        entry.get("package", name): entry["path"]
        for name, entry in entries.items()
        if isinstance(entry, dict) and "path" in entry
    }
    found: list[str] = []
    pending = [places[package]]
    while pending:
        place = pending.pop()
        if place in found:
            continue
        found.append(place)
        manifest = tomllib.loads((folder / place / "Cargo.toml").read_text())
        for table in (manifest, *manifest.get("target", {}).values()):
            for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
                for name, entry in table.get(kind, {}).items():
                    name = entry.get("package", name) if isinstance(entry, dict) else name
                    if name in places:
                        pending.append(places[name])
    return found


def packages(lock: str) -> list[str]:
    return [block for block in lock.strip().split("\n\n") if "[[package]]" in block]


def pinned(block: str) -> str:
    return "\n".join(re.findall(r"^(?:name|version|checksum) = .*", block, re.M))


def make_copy(copy: Path, settings: dict[str, str]) -> None:
    """Copy the crates behind `PACKAGES` and add Verus's library where there are contracts."""
    shutil.rmtree(copy, ignore_errors=True)
    # Fresh timestamps stop Cargo from reusing the build of the previous copy.
    ignore = shutil.ignore_patterns(".git", "target")
    shutil.copytree(ROOT, copy, ignore=ignore, copy_function=shutil.copy)

    kept = list(dict.fromkeys(place for package in PACKAGES for place in crates_behind(copy, package)))
    members = "".join(f'  "{place}",\n' for place in kept)
    root = copy / "Cargo.toml"
    text = re.sub(
        r"^((?:default-)?members) = \[.*?^\]", rf"\1 = [\n{members}]", root.read_text(), flags=re.M | re.S
    )
    root.write_text(text)

    library = [block for block in packages(LOCK.read_text()) if LIBRARY.search(block)]
    version = next(p["version"] for p in tomllib.loads(LOCK.read_text())["package"] if p["name"] == "vstd")
    for place in kept:
        manifest = copy / place / "Cargo.toml"
        text = CONFLICT.sub("", manifest.read_text()).replace(', "dep:regorus"]', "]")
        if tomllib.loads(text)["package"]["name"] in PACKAGES:
            manifest.write_text(f"{text}\n[target.'cfg(verus)'.dependencies]\nvstd = \"={version}\"\n")

    lock = copy / "Cargo.lock"
    own = [block for block in lock.read_text().strip().split("\n\n") if not LIBRARY.search(block)]
    lock.write_text("\n\n".join([*own, *library]) + "\n")
    # Cargo drops the packages that the copy does not use. Anything else it changes
    # would mean that the proof is about other dependencies than the ones that ship.
    subprocess.run(
        ["cargo", "metadata", "-q", "--format-version", "1"],
        cwd=copy,
        env=settings,
        stdout=subprocess.DEVNULL,
        check=True,
    )
    allowed = {pinned(block) for block in [*own, *library]}
    if moved := [block for block in packages(lock.read_text()) if pinned(block) not in allowed]:
        sys.exit(f"error: the copy has another version of a package:\n{moved[0]}")


def results(output: str) -> list[dict]:
    """Return Verus's reports. Cargo prints other lines around them."""
    found, decoder = [], json.JSONDecoder()
    start = output.find("{")
    while start >= 0:
        try:
            report, end = decoder.raw_decode(output, start)
        except json.JSONDecodeError:
            end = start + 1
        else:
            if isinstance(report, dict) and "verification-results" in report:
                found.append(report["verification-results"])
        start = output.find("{", end)
    return found


def environment(build: Path) -> dict[str, str]:
    """Return the settings for a run of Verus that builds in this folder."""
    rust = TOOLS / "rust-version"
    if not rust.is_file():
        print("error: run `make setup-verus` first", file=sys.stderr)
        sys.exit(UNREADABLE)
    return {
        **os.environ,
        "RUSTUP_HOME": str(TOOLS / "rustup"),
        "RUSTUP_TOOLCHAIN": rust.read_text().strip(),
        "PATH": f"{TOOLS / 'verus'}:{os.environ['PATH']}",
        # Verus turns each trusted statement into an `unsafe` stub, which the
        # workspace forbids. PPE's own builds keep the ban.
        "RUSTFLAGS": "--cfg verus --cap-lints=warn",
        "CARGO_TARGET_DIR": str(build),
    }


def verify(package: str, folder: Path, settings: dict[str, str], *options: str) -> Run:
    """Run Verus on one crate."""
    # Verus reports nothing for a crate that Cargo has already built.
    built = Path(settings["CARGO_TARGET_DIR"]) / "verus-partial"
    subprocess.run(
        ["cargo", "clean", "--locked", "-p", package, "--target-dir", str(built)],
        cwd=folder,
        env=settings,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    features = [f"--features={','.join(names)}"] if (names := PACKAGES.get(package)) else []
    done = subprocess.run(
        ["cargo", "verus", "focus", "--locked", "-p", package, *features, "--", "--output-json", *options],
        cwd=folder,
        env=settings,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    reports = results(done.stdout)
    proved = sum(report.get("verified", 0) for report in reports)
    failed = sum(report.get("errors", 0) for report in reports)
    return Run(proved, failed, done.returncode == 0 and proved > 0, done.stderr)


def prove(package: str, folder: Path, settings: dict[str, str]) -> int:
    """Prove the contracts of one crate and print a line about it."""
    run = verify(package, folder, settings)
    if run.failed or not run.finished:
        sys.stderr.write(run.output)
    if run.failed:
        print(f"{package}: Not proved: {run.failed}. Verus names each contract above.")
        return NOT_PROVED
    if not run.finished:
        print(
            f"{package}: Could not tell: Verus did not finish. This does not mean that a contract is broken."
        )
        return UNREADABLE
    print(f"{package}: Proved: {run.proved}. Every contract holds.")
    return HOLDS


def main() -> int:
    settings = environment(BUILD)
    copy = BUILD / "source"
    make_copy(copy, settings)
    crates = [*((package, copy) for package in PACKAGES), CHECKER]
    # The worst result counts: a broken contract, then a run that says nothing.
    verdicts = {NOT_PROVED if check_trusted.main() else HOLDS}
    verdicts |= {prove(package, folder, settings) for package, folder in crates}
    return next(verdict for verdict in (NOT_PROVED, UNREADABLE, HOLDS) if verdict in verdicts)


if __name__ == "__main__":
    sys.exit(main())
