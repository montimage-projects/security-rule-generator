#!/usr/bin/env python3
"""Check that every rule excerpt in the learn-then-detect reference is copied verbatim from a tested rule.

skills/mmt-rule-generator/references/learn-then-detect.md shows rule XML and embedded C taken from the rules
this bundle tested (mmt-rules/). Each fenced code block that follows a marker line

    <!-- snippet: examples/2026-12-04-learn-then-detect/mmt-rules/295.ip_mac_binding_arp.xml -->

must appear byte for byte in that file (the whole file or a contiguous part of it), so the doc cannot drift
from what compile_rule -Werror and test_rule.sh checked. A marker without a block, a missing file, a path
outside the repository or a doc with no marker fails.

Usage:
  check_doc_snippets.py [--doc PATH] [--root DIR]

Defaults: --root is the repository holding this script, --doc is
<root>/skills/mmt-rule-generator/references/learn-then-detect.md.
Prints PASS/FAIL per excerpt, then RESULT PASS (exit 0) or RESULT FAIL (exit 2). Exit 1: usage error.
Standard library only.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

MARKER = re.compile(r"^<!-- snippet: (\S+) -->$")
FENCE = re.compile(r"^(`{3,})[A-Za-z]*$")


def excerpts(doc: str) -> list[tuple[int, str, str | None]]:
    """(line number, path, block text or None) for every marker, in document order."""
    lines = doc.split("\n")
    found = []
    for i, line in enumerate(lines):
        m = MARKER.match(line)
        if not m:
            continue
        open_fence = FENCE.match(lines[i + 1]) if i + 1 < len(lines) else None
        if not open_fence:
            found.append((i + 1, m.group(1), None))
            continue
        end = next((j for j in range(i + 2, len(lines)) if lines[j] == open_fence.group(1)), None)
        block = None if end is None else "\n".join(lines[i + 2:end]) + "\n"
        found.append((i + 1, m.group(1), block))
    return found


def main(argv: list[str]) -> int:
    root_default = Path(__file__).resolve().parents[3]
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", type=Path, default=root_default)
    ap.add_argument("--doc", type=Path)
    args = ap.parse_args(argv)
    root = args.root.resolve()
    doc_path = args.doc or root / "skills/mmt-rule-generator/references/learn-then-detect.md"
    try:
        doc = doc_path.read_text(encoding="utf-8")
    except OSError as e:
        print(f"Error: cannot read {doc_path}: {e.strerror}", file=sys.stderr)
        return 1
    found = excerpts(doc)
    failed = 0
    if not found:
        print(f"FAIL {doc_path.name}: no '<!-- snippet: <path> -->' marker")
        failed = 1
    for line, rel, block in found:
        target = (root / rel).resolve()
        if block is None:
            print(f"FAIL line {line}: marker for {rel} is not followed by a closed fenced code block")
        elif root not in target.parents:
            print(f"FAIL line {line}: {rel} is outside {root}")
        elif not target.is_file():
            print(f"FAIL line {line}: {rel} not found")
        elif block not in target.read_text(encoding="utf-8"):
            print(f"FAIL line {line}: block is not a verbatim excerpt of {rel}")
        else:
            print(f"PASS line {line}: {len(block.splitlines())} line(s) match {rel}")
            continue
        failed += 1
    print("RESULT PASS" if failed == 0 else f"RESULT FAIL ({failed} excerpt(s))")
    return 0 if failed == 0 else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
