#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors
"""Check each session rule against each setting of the model, with TLC.

Prints a table and compares it with the expected results below. `--trace` shows the
shortest order of events that breaks one rule.

TLC needs Java. Its pinned release, about 2 MB, is downloaded to target/ on the first run.

Usage (from the repo root):

  python3 verification/models/session/check.py
  python3 verification/models/session/check.py --trace "store per replica" SeesEarlierSaves
"""

from __future__ import annotations


import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

MODEL = Path(__file__).resolve().parent / "Session.tla"
ROOT = MODEL.parents[3]
RELEASE = "v1.7.4"
SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
JAR = ROOT / "target" / "tla-tools" / f"tla2tools-{RELEASE}.jar"
# macOS ships a stub `java` that exists but fails, so each candidate is run.
JAVAS = ("/opt/homebrew/opt/openjdk/bin/java", "/usr/local/opt/openjdk/bin/java")
RULES = ["SeesReceivedResponses", "SeesEarlierSaves", "NothingNewAtSend", "NoneWaitingAtSend", "SavedFirst"]
TODAY = {
    "SharedStore": True,
    "HoldsResponse": True,
    "Expires": False,
    "SavesBeforeSend": True,
    "StopsOnFailure": True,
}
# Each setting changes today's design with a shared store. The word gives the expected
# result of each rule in order: H holds, B broken.
SETTINGS = {
    "shared store": ({}, "HHBBH"),
    "store per replica": ({"SharedStore": False}, "BBBBH"),
    "shared, streamed response": ({"HoldsResponse": False}, "BHBBH"),
    "shared, session may expire": ({"Expires": True}, "BBBBH"),
    "broken: saves after sending": ({"SavesBeforeSend": False}, "HHBBB"),
    "broken: ignores a failed save": ({"StopsOnFailure": False}, "BHBBB"),
}


def find_java() -> str:
    home = os.environ.get("JAVA_HOME")
    for java in (*([f"{home}/bin/java"] if home else []), "java", *JAVAS):
        if shutil.which(java) and subprocess.run([java, "-version"], capture_output=True).returncode == 0:
            return java
    sys.exit("error: TLC needs a Java runtime")


def fetch_tlc() -> None:
    """Download the pinned release of TLC once, and check it on every run."""
    if not JAR.is_file():
        JAR.parent.mkdir(parents=True, exist_ok=True)
        part = JAR.with_suffix(".part")
        url = f"https://github.com/tlaplus/tlaplus/releases/download/{RELEASE}/tla2tools.jar"
        command = ["curl", "--fail", "--silent", "--show-error", "--location", "--output", str(part), url]
        subprocess.run(command, check=True)
        part.rename(JAR)
    if hashlib.sha256(JAR.read_bytes()).hexdigest() != SHA256:
        sys.exit(f"error: checksum mismatch for {JAR}")


def run_tlc(java: str, changes: dict, rule: str, requests: int) -> tuple[str, str]:
    """Return H, B or an error, and TLC's output."""
    constants = {**TODAY, **changes}
    names = ", ".join(f"r{i}" for i in range(1, requests + 1))
    lines = [f"  Requests = {{{names}}}", "  Replicas = {a, b}"]
    lines += [f"  {name} = {str(value).upper()}" for name, value in constants.items()]
    text = (
        "SPECIFICATION Spec\nCONSTANTS\n" + "\n".join(lines) + f"\nINVARIANT {rule}\nCHECK_DEADLOCK FALSE\n"
    )
    with tempfile.TemporaryDirectory() as folder:
        # TLC looks for the configuration beside the model.
        shutil.copy(MODEL, folder)
        (Path(folder) / "Session.cfg").write_text(text)
        # TLC unpacks its library into the temporary folder, where parallel runs would collide.
        command = [
            java,
            f"-Djava.io.tmpdir={folder}",
            "-XX:+UseSerialGC",
            "-Xmx1g",
            "-cp",
            str(JAR),
            "tlc2.TLC",
        ]
        command += ["-workers", "1", "-config", "Session.cfg", "Session.tla"]
        output = subprocess.run(command, cwd=folder, capture_output=True, text=True, timeout=300).stdout
    if f"Invariant {rule} is violated" in output:
        return "B", output
    # Only a finished search shows that a rule holds.
    if "No error has been found" in output and re.search(r"\b0 states left on queue", output):
        return "H", output
    return "error", output


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("--requests", type=int, default=2, help="how many requests share the session")
    parser.add_argument("--trace", nargs=2, metavar=("SETTING", "RULE"), help="show how one rule breaks")
    options = parser.parse_args()
    java = find_java()
    fetch_tlc()
    if options.trace:
        setting, rule = options.trace
        print(run_tlc(java, SETTINGS[setting][0], rule, options.requests)[1])
        return 0

    cases = [(setting, rule) for setting in SETTINGS for rule in RULES]
    with ThreadPoolExecutor(4) as pool:
        results = list(
            pool.map(lambda case: run_tlc(java, SETTINGS[case[0]][0], case[1], options.requests), cases)
        )
    found = {case: result for case, (result, _) in zip(cases, results)}
    counts = [
        int(n.replace(",", ""))
        for _, o in results
        for n in re.findall(r"([\d,]+) distinct states found, 0 states left", o)
    ]
    print(f"{'':<32}" + "".join(f"{rule:<23}" for rule in RULES))
    for setting in SETTINGS:
        words = [{"H": "holds", "B": "BROKEN"}.get(found[setting, rule], "ERROR") for rule in RULES]
        print(f"{setting:<32}" + "".join(f"{word:<23}" for word in words))
    print(
        f"{options.requests} requests, 2 replicas. Each rule that holds was checked in every reachable state, up to {max(counts, default=0):,}."
    )
    wrong = [case for case in cases if found[case] != SETTINGS[case[0]][1][RULES.index(case[1])]]
    for setting, rule in wrong:
        print(f"unexpected: {rule} with {setting}: {found[setting, rule]}", file=sys.stderr)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
