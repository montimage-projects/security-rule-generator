"""The typed result of a run, its JSON form, and the report.md parser."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

REPORT_FILE = "report.md"

SKILL_STATUSES = ("COMPLETE", "PARTIAL", "BLOCKED", "WONT_FIX")
"""The statuses the skills write on the status line of report.md (its first `#` heading)."""

EXIT_CODES = {
    "COMPLETE": 0,
    "PARTIAL": 1,
    "BLOCKED": 2,
    "WONT_FIX": 3,
    "NO_REPORT": 4,
    "ERROR": 5,
    "WAITING": 6,
}
"""Process exit code per status. `NO_REPORT`, `ERROR` and `WAITING` are the runner's own statuses."""

USAGE_EXIT_CODE = 64

_STATUS = "|".join(SKILL_STATUSES)
# "# Rule 230 — name: STATUS", "# Snort rule 1000001 — name: STATUS", and text after the status.
_FIRST_LINE = re.compile(
    r"^#\s*(?:[A-Za-z][\w-]*\s+)?[Rr]ule\s+(\S+)\s+[—–-]\s+(.*?):\s*("
    + _STATUS
    + r")(?=\s|$)"
)
_STATUS_WORD = re.compile(r"(?<![\w-])(" + _STATUS + r")(?![\w-])")
_RULE_ID = re.compile(r"^#.*?\b[Rr]ule\s+(\d+)\b")
_BACKTICKED = re.compile(r"`([^`\s]+)`")
_ARTIFACTS = re.compile(r"^##\s+Artifacts\b")
_EVIDENCE_GLOBS = (
    "regression-*.txt",
    "recall-guard.txt",
    "compare/*.txt",
    "candidates.txt",
)


@dataclass(frozen=True)
class RunResult:
    """The outcome of one run. `to_dict()` is the CLI's `--json` output."""

    status: str
    skill: str
    input: str
    mode: str
    model: str
    work_dir: str
    thread_id: str
    report_path: str | None = None
    rule_id: str | None = None
    title: str | None = None
    rules: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    questions_path: str | None = None
    reason: str | None = None
    question: dict[str, Any] | None = None
    checked_status: str | None = None
    checks: list[dict[str, Any]] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        return EXIT_CODES[self.status]

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "exit_code": self.exit_code}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)


@dataclass(frozen=True)
class ParsedReport:
    """What report.md states: its status line and the files it points to."""

    status: str | None
    rule_id: str | None
    title: str | None
    first_line: str
    rules: list[str]
    evidence: list[str]


def find_report(work_dir: Path, checkout: Path, *, since: float) -> Path | None:
    """Locate the run's report.md.

    The work dir first, then the newest report.md the run wrote in a directory under the work
    dir, then under the checkout's `examples/` (where mmt-rule-review writes its bundle).
    Files older than `since` belong to an earlier run and are ignored.
    """
    direct = work_dir / REPORT_FILE
    if direct.is_file() and direct.stat().st_mtime >= since:
        return direct
    for root, pattern in (
        (work_dir, f"**/{REPORT_FILE}"),
        (checkout, f"examples/*/{REPORT_FILE}"),
    ):
        fresh = [
            p for p in root.glob(pattern) if p.is_file() and p.stat().st_mtime >= since
        ]
        if fresh:
            return max(fresh, key=lambda p: p.stat().st_mtime)
    return None


def _existing(names: list[str], roots: list[Path]) -> list[str]:
    found: dict[str, None] = {}
    for name in names:
        for root in roots:
            candidate = root / name
            if candidate.exists():
                found[str(candidate.resolve())] = None
                break
    return list(found)


def _status_line(text: str) -> str:
    """The first `#` heading of the report, after any preamble; line 1 when there is no heading."""
    lines = [line.strip() for line in text.split("\n")]
    return next((line for line in lines if line.startswith("#")), lines[0])


def _artifacts_section(text: str) -> str:
    """The body of the report's `## Artifacts` section, up to the next `#`/`##` heading; "" when there is none."""
    body: list[str] | None = None
    for line in text.split("\n"):
        if body is None:
            if _ARTIFACTS.match(line.strip()):
                body = []
        elif re.match(r"#{1,2}\s", line):
            break
        else:
            body.append(line)
    return "\n".join(body or [])


def _rule_names(names: list[str]) -> list[str]:
    stripped = (n.replace("$WORK/", "") for n in names)
    return [n for n in stripped if n.startswith("rules/") and n.endswith(".xml")]


def _produced_rule_names(text: str, rule_id: str | None) -> list[str]:
    """The rules/*.xml the run produced.

    The ones the `## Artifacts` section names; a rule cited elsewhere (an existing rule in
    `## Comparison with existing rules`) is not the run's. Without such names: the rules whose
    file name starts with `<rule_id>.`, or every rules/*.xml the report names when no id is known.
    """
    artifacts = _rule_names(_BACKTICKED.findall(_artifacts_section(text)))
    if artifacts:
        return artifacts
    named = _rule_names(_BACKTICKED.findall(text))
    if rule_id is None:
        return named
    return [n for n in named if Path(n).name.startswith(f"{rule_id}.")]


def parse_report(report: Path, *, work_dir: Path, checkout: Path) -> ParsedReport:
    """Read the status line of report.md and resolve the rule and evidence files it names.

    The status line is the first `#` heading: a preamble a model writes before it is skipped,
    and a status word outside that heading is never used.
    """
    text = report.read_text(encoding="utf-8", errors="replace")
    first_line = _status_line(text)
    match = _FIRST_LINE.match(first_line)
    names = [n.replace("$WORK/", "") for n in _BACKTICKED.findall(text)]
    roots = [report.parent, checkout, work_dir]
    evidence_names = [
        n for n in names if n.startswith(("check/", "compare/")) or n.endswith(".txt")
    ]
    evidence = _existing(evidence_names, roots)
    for root in dict.fromkeys((report.parent, work_dir)):
        for pattern in _EVIDENCE_GLOBS:
            evidence += [
                str(p.resolve())
                for p in sorted(root.glob(pattern))
                if str(p.resolve()) not in evidence
            ]
    status, rule_id, title = match.group(3, 1, 2) if match else (None, None, None)
    if match is None and first_line.startswith("#"):
        # Another heading shape: the status is the one status word the line carries.
        words = set(_STATUS_WORD.findall(first_line))
        if len(words) == 1:
            status = words.pop()
            numbered = _RULE_ID.match(first_line)
            rule_id = numbered.group(1) if numbered else None
    rules = _existing(_produced_rule_names(text, rule_id), roots)
    rules += [
        str(p.resolve())
        for p in sorted(report.parent.glob("rules/*.xml"))
        if str(p.resolve()) not in rules
    ]
    return ParsedReport(
        status=status,
        rule_id=rule_id,
        title=title,
        first_line=first_line,
        rules=rules,
        evidence=evidence,
    )
