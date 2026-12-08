#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Convert captured `cargo test` output into a JUnit XML report for GitLab.

Usage: libtest-junit.py OUTPUT.xml LOG [LOG ...]

Each LOG is the combined stdout and stderr of one `cargo test` run. The file
name without its extension prefixes every suite name, so two runs of the same
tests under different features stay apart in the report.

This reads the stable libtest text format rather than `--format json`, which
needs a nightly toolchain or RUSTC_BOOTSTRAP. Per-test durations are not in
that format, so only each suite's total time is reported.
"""

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

RUNNING = re.compile(r"^\s*Running (?P<what>.+?) \((?P<path>[^)]+)\)\s*$")
DOCTESTS = re.compile(r"^\s*Doc-tests (?P<crate>\S+)\s*$")
RESULT = re.compile(
    r"^test (?P<name>.+) \.\.\. (?P<outcome>ok|FAILED|ignored(?:, .*)?)\s*$"
)
FINISHED = re.compile(r"^test result: .* finished in (?P<secs>[0-9.]+)s\s*$")
FAILURE_HEADER = re.compile(r"^---- (?P<name>.+) stdout ----\s*$")


def suite_name(label: str, line: str) -> str | None:
    """Name a suite from a cargo `Running` or `Doc-tests` line."""
    running = RUNNING.match(line)
    if running:
        binary = Path(running["path"]).stem
        crate = re.sub(r"-[0-9a-f]{16}$", "", binary)
        return f"{label}: {crate} {running['what']}"
    doctests = DOCTESTS.match(line)
    if doctests:
        return f"{label}: {doctests['crate']} doc-tests"
    return None


def parse(label: str, text: str) -> list[dict]:
    suites: list[dict] = []
    current: dict | None = None
    capture: list[str] | None = None
    for line in text.splitlines():
        name = suite_name(label, line)
        if name is not None:
            current = {"name": name, "cases": {}, "order": [], "time": "0"}
            suites.append(current)
            capture = None
            continue
        if current is None:
            continue
        header = FAILURE_HEADER.match(line)
        if header:
            capture = (
                current["cases"].setdefault(header["name"], {}).setdefault("output", [])
            )
            continue
        if capture is not None:
            if line.strip() in ("failures:", "successes:") or line.startswith(
                "test result:"
            ):
                capture = None
            else:
                capture.append(line)
                continue
        result = RESULT.match(line)
        if result:
            case = current["cases"].setdefault(result["name"], {})
            case["outcome"] = result["outcome"]
            current["order"].append(result["name"])
            continue
        finished = FINISHED.match(line)
        if finished:
            current["time"] = finished["secs"]
    return suites


def build(suites: list[dict]) -> ET.ElementTree:
    root = ET.Element("testsuites")
    for suite in suites:
        if not suite["order"]:
            continue
        failures = skipped = 0
        node = ET.SubElement(root, "testsuite", name=suite["name"], time=suite["time"])
        for name in suite["order"]:
            case = suite["cases"][name]
            classname, _, short = name.rpartition("::")
            element = ET.SubElement(
                node,
                "testcase",
                name=short or name,
                classname=f"{suite['name']} {classname}".strip(),
            )
            outcome = case["outcome"]
            if outcome == "FAILED":
                failures += 1
                failure = ET.SubElement(element, "failure", message="FAILED")
                failure.text = "\n".join(case.get("output", []))
            elif outcome.startswith("ignored"):
                skipped += 1
                ET.SubElement(element, "skipped", message=outcome)
        node.set("tests", str(len(suite["order"])))
        node.set("failures", str(failures))
        node.set("skipped", str(skipped))
        node.set("errors", "0")
    return ET.ElementTree(root)


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print((__doc__ or "").strip(), file=sys.stderr)
        return 2
    output, logs = Path(argv[1]), [Path(arg) for arg in argv[2:]]
    suites: list[dict] = []
    for log in logs:
        if log.exists():
            suites += parse(log.stem, log.read_text(errors="replace"))
        else:
            print(
                f"{log} is missing; the run stopped before it started", file=sys.stderr
            )
    tree = build(suites)
    ET.indent(tree)
    tree.write(output, encoding="utf-8", xml_declaration=True)
    total = sum(len(suite["order"]) for suite in suites)
    print(f"wrote {output}: {total} test results in {len(suites)} suites")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
