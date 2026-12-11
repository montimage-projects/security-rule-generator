#!/usr/bin/env python3
"""Benchmark harness for codebase-optimizer runs: frozen inputs, in-process timing.

Usage:
  python bench/bench.py golden SCENARIO      # print the scenario's output once (for golden comparison)
  python bench/bench.py time SCENARIO [N]    # 2 warm-up runs, then N (default 10) measured runs; JSON on stdout

Every input is a file tracked in this repository; bench/inputs.txt lists them. The code under test
is imported from the checkout that holds this file (its own src/ and skills/), so a worktree of an
older commit measures its own code.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
INPUTS = [
    ROOT / line for line in (ROOT / "bench" / "inputs.txt").read_text().split() if line
]


def _load(skill: str, script: str):
    spec = importlib.util.spec_from_file_location(
        f"bench_{script}", ROOT / "skills" / skill / "scripts" / f"{script}.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _call(fn, argv) -> str:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = fn(argv)
        except SystemExit as exc:
            code = exc.code
    return f"exit {code}\n{out.getvalue()}{err.getvalue()}"


def _rel(path: Path) -> str:
    return str(path.relative_to(ROOT))


def _rule_files():
    return [p for p in INPUTS if p.suffix == ".rules"]


def _rule_lines():
    lines = []
    for path in _rule_files():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                lines.append(line.strip())
    return lines


def parse_snort() -> str:
    mod = _load("snort-to-mmt-rule", "snort_parse")
    parts = [_call(mod.main, ["--file", str(p)]) for p in _rule_files()]
    for i, line in enumerate(_rule_lines()):
        parts.append(_call(mod.main, [line, "--format", "xml", "--id", str(900 + i)]))
    return "\n".join(parts)


def parse_suricata() -> str:
    mod = _load("suricata-to-mmt-rule", "suricata_parse")
    parts = [_call(mod.main, ["--file", str(p)]) for p in _rule_files()]
    for i, line in enumerate(_rule_lines()):
        parts.append(_call(mod.main, [line, "--format", "xml", "--id", str(900 + i)]))
    return "\n".join(parts)


def attack_signal() -> str:
    mod = _load("mmt-rule-generator", "check_attack_signal")
    parts = []
    for report in (p for p in INPUTS if p.name == "report.md"):
        rules = (
            sorted((report.parent / "rules").glob("*.xml"))
            if (report.parent / "rules").is_dir()
            else []
        )
        if not rules:
            continue
        argv = ["--report", str(report)]
        for rule in rules:
            argv += ["--rule", str(rule)]
        parts.append(
            _rel(report) + "\n" + _call(mod.main, argv).replace(str(ROOT), "<ROOT>")
        )
    return "\n".join(parts)


def checks_table() -> str:
    from secrulegen.verify import checks_table_rows

    return "\n".join(
        f"{_rel(p)} {checks_table_rows(p.read_text(encoding='utf-8'))!r}"
        for p in INPUTS
        if p.name == "report.md"
    )


def skills_list() -> str:
    from secrulegen.cli import main

    return _call(main, ["list", "--json", "--skills", str(ROOT / "skills")]).replace(
        str(ROOT), "<ROOT>"
    )


SCENARIOS = {
    f.__name__: f
    for f in (parse_snort, parse_suricata, attack_signal, checks_table, skills_list)
}
# Repeats per measured run, fixed so one run of each scenario takes at least 100 ms at the baseline.
REPEATS = {
    "parse_snort": 3,
    "parse_suricata": 3,
    "attack_signal": 4,
    "checks_table": 25,
    "skills_list": 20,
}


def main(argv: list[str]) -> int:
    mode, name = argv[0], argv[1]
    fn = SCENARIOS[name]
    if mode == "golden":
        sys.stdout.write(fn().replace(str(ROOT), "<ROOT>"))
        return 0
    runs = int(argv[2]) if len(argv) > 2 else 10
    times = []
    for i in range(2 + runs):
        start = time.perf_counter()
        for _ in range(REPEATS[name]):
            fn()
        if i >= 2:
            times.append(time.perf_counter() - start)
    print(
        json.dumps(
            {
                "scenario": name,
                "repeats": REPEATS[name],
                "median": statistics.median(times),
                "min": min(times),
                "max": max(times),
                "times": times,
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
