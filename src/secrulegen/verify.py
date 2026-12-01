"""Checks the runner makes, outside the model, on a report that claims COMPLETE.

The model writes the status on the first line of report.md. For `mmt-rule-generator` a reported
COMPLETE is then checked against what the runner can see for itself
(`skills/mmt-rule-generator/references/final-report.md`, *Status rules*):

- `compile`: every rule the run produced compiles with `-Werror` (`compile_rule` of the checkout);
- `attack_signal`: `check_attack_signal.py --report` passes on the report and the rules;
- `checks_table`: the report's Checks table has no `UNTESTED` or failing row;
- `docker`: a Docker daemon is reachable, so cyberlab labs could run. Without one the skill's
  own documentation caps a run at PARTIAL.

The status the model reported is kept; `checked_status` says whether the claim held.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

CHECKED_SKILLS = ("mmt-rule-generator",)
"""The skills whose reported COMPLETE the runner checks."""

_TIMEOUT = 120
_COMPILE_FAILURE = re.compile(r"ERROR_SEC|HALT_SEC|warning:|error:")
_ATTACK_LABEL = re.compile(r"^\*\*Attack\.\*\*", re.MULTILINE)
_CHECKS_HEADING = re.compile(r"^##\s+Checks\b")
_BAD_STATUS = re.compile(r"\b(UNTESTED|FAIL(?:ED)?)\b")


@dataclass(frozen=True)
class ReportCheck:
    """One check made by the runner. `passed` is `None` when the check was skipped."""

    name: str
    passed: bool | None
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


Compiler = Callable[[Path], tuple[bool, str]]
"""Compiles one rule with -Werror: (passed, detail)."""


def compile_with_checkout(checkout: Path) -> Compiler:
    """A compiler that runs the checkout's `compile_rule` with `-Werror`.

    `compile_rule` exits 0 even when gcc fails, so the verdict comes from the `.so` and the
    log, as in the skills' `test_rule.sh` and `scripts/live_run.sh`.
    """

    def compile_rule(rule: Path) -> tuple[bool, str]:
        binary = checkout / "compile_rule"
        if not binary.is_file():
            return False, f"compile_rule not found in {checkout}"
        with tempfile.TemporaryDirectory() as tmp:
            so = Path(tmp) / "rule.so"
            try:
                done = subprocess.run(
                    [str(binary), str(so), str(rule), "-Werror"],
                    cwd=tmp, capture_output=True, text=True, timeout=_TIMEOUT, check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                return False, f"compile_rule did not run: {exc}"
            log = done.stdout + done.stderr
            if so.is_file() and not _COMPILE_FAILURE.search(log):
                return True, "built, no warning"
            first = next((line for line in log.splitlines() if _COMPILE_FAILURE.search(line)), "no .so built")
            return False, first.strip()[:200]

    return compile_rule


def docker_reachable() -> bool:
    """True when `docker info` reaches a daemon, as `secrulegen doctor` checks it."""
    if shutil.which("docker") is None:
        return False
    try:
        info = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True, text=True, timeout=20, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return info.returncode == 0


def checks_table_rows(text: str) -> list[tuple[str, str]] | None:
    """(check, status) of each row of the report's `## Checks` table; None when there is no such table."""
    rows: list[tuple[str, str]] | None = None
    for line in text.split("\n"):
        stripped = line.strip()
        if rows is None:
            if _CHECKS_HEADING.match(stripped):
                rows = []
            continue
        if re.match(r"#{1,2}\s", stripped):
            break
        if not stripped.startswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if not cells or set("".join(cells)) <= set("-: ") or cells[0].lower() == "check":
            continue
        rows.append((cells[0], cells[-1]))
    return rows


def _check_compile(rules: Sequence[Path], compile_rule: Compiler) -> ReportCheck:
    if not rules:
        return ReportCheck("compile", False, "the report lists no rule file that exists")
    failed = []
    for rule in rules:
        ok, detail = compile_rule(rule)
        if not ok:
            failed.append(f"{rule.name}: {detail}")
    if failed:
        return ReportCheck("compile", False, "; ".join(failed))
    return ReportCheck("compile", True, f"{len(rules)} rule(s) compiled with -Werror")


def _check_attack_signal(report: Path, text: str, rules: Sequence[Path], skill_dir: Path | None) -> ReportCheck:
    if not _ATTACK_LABEL.search(text):
        # Reports written before the skill required the labelled explanation (#62, #51) have no
        # `**Attack.**` part: the check would only say the report is old, so it is skipped and said so.
        return ReportCheck("attack_signal", None, "skipped: the report has no labelled attack-and-signal explanation (no **Attack.** part)")
    script = skill_dir / "scripts" / "check_attack_signal.py" if skill_dir else None
    if script is None or not script.is_file():
        return ReportCheck("attack_signal", False, "check_attack_signal.py not found in the skill")
    command = [sys.executable, str(script), "--report", str(report)]
    for rule in rules:
        command += ["--rule", str(rule)]
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=_TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ReportCheck("attack_signal", False, f"check_attack_signal.py did not run: {exc}")
    if done.returncode == 0:
        return ReportCheck("attack_signal", True, "RESULT PASS")
    failures = [line[5:] for line in done.stdout.splitlines() if line.startswith("FAIL ")]
    return ReportCheck("attack_signal", False, "RESULT FAIL: " + ("; ".join(failures[:5]) or done.stdout.strip()[-200:]))


def _check_table(text: str) -> ReportCheck:
    rows = checks_table_rows(text)
    if not rows:
        return ReportCheck("checks_table", False, "the report has no Checks table")
    bad = [f"{check}: {status}" for check, status in rows if _BAD_STATUS.search(status)]
    if bad:
        return ReportCheck("checks_table", False, "; ".join(bad))
    return ReportCheck("checks_table", True, f"{len(rows)} rows, none UNTESTED or failing")


def _check_docker(docker: bool) -> ReportCheck:
    if docker:
        return ReportCheck("docker", True, "a Docker daemon is reachable: labs could run")
    return ReportCheck("docker", False, "no Docker daemon: cyberlab labs could not run, so the run is at most PARTIAL")


def check_complete(
    report: Path,
    rules: Sequence[str | Path],
    *,
    skill_dir: Path | None,
    compile_rule: Compiler,
    docker: bool,
) -> list[ReportCheck]:
    """The runner's checks of a report that claims COMPLETE, in a fixed order."""
    text = report.read_text(encoding="utf-8", errors="replace")
    paths = [Path(rule) for rule in rules]
    return [
        _check_compile(paths, compile_rule),
        _check_attack_signal(report, text, paths, skill_dir),
        _check_table(text),
        _check_docker(docker),
    ]


def checked_status(status: str, checks: Sequence[ReportCheck]) -> str | None:
    """COMPLETE when every check that ran passed, PARTIAL when one failed; None when no check ran."""
    if status != "COMPLETE" or not checks:
        return None
    return "PARTIAL" if any(check.passed is False for check in checks) else "COMPLETE"
