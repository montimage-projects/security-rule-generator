"""AC2: the Anthropic container run is recorded with its report and independent compile verdict."""

from __future__ import annotations

import json

from helpers import REPO_ROOT

from secrulegen.result import parse_report

RECORD = REPO_ROOT / "docs" / "live-runs" / "2026-11-25-anthropic"


def test_the_anthropic_live_run_record_is_complete() -> None:
    summary = (RECORD / "summary.md").read_text(encoding="utf-8")
    result = json.loads((RECORD / "result.json").read_text(encoding="utf-8"))
    compile_output = (RECORD / "compile.txt").read_text(encoding="utf-8")
    index = (REPO_ROOT / "docs" / "live-runs.md").read_text(encoding="utf-8")

    assert "anthropic:claude-sonnet-5-5" in summary
    assert "secrulegen run mmt-rule-generator 'CVE-2021-44228' --unattended" in summary
    assert (result["status"], result["model"], result["rule_id"]) == ("PARTIAL", "anthropic:claude-sonnet-5-5", "230")
    assert "0 PASS /home/agent/mmt-security/rules/230.log4shell_jndi_lookup.xml" in compile_output
    assert "live-runs/2026-11-25-anthropic/report.md" in index


def test_the_recorded_report_and_produced_rule_are_present() -> None:
    report = RECORD / "report.md"
    rule = RECORD / "rules" / "230.log4shell_jndi_lookup.xml"

    parsed = parse_report(report, work_dir=RECORD, checkout=REPO_ROOT)

    assert report.is_file()
    assert rule.is_file()
    assert (parsed.status, parsed.rule_id) == ("PARTIAL", "230")
    assert "<beginning" in rule.read_text(encoding="utf-8")
    assert (RECORD / "questions.md").is_file()
