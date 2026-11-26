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


LAB_RECORD = REPO_ROOT / "docs" / "live-runs" / "2026-11-26-anthropic-labs"


def test_the_anthropic_run_with_labs_is_recorded_complete() -> None:
    """#57: a COMPLETE run with the Docker socket mounted, recorded next to the earlier runs."""
    summary = (LAB_RECORD / "summary.md").read_text(encoding="utf-8")
    result = json.loads((LAB_RECORD / "result.json").read_text(encoding="utf-8"))
    compile_output = (LAB_RECORD / "compile.txt").read_text(encoding="utf-8")
    index = (REPO_ROOT / "docs" / "live-runs.md").read_text(encoding="utf-8")

    assert "host Docker socket mounted" in summary
    assert "secrulegen run mmt-rule-generator 'T1110.001" in summary
    assert "doctor_exit=0" in (LAB_RECORD / "doctor.txt").read_text(encoding="utf-8")
    assert (result["status"], result["model"], result["rule_id"]) == ("COMPLETE", "anthropic:claude-sonnet-5-5", "230")
    assert "0 PASS " in compile_output and compile_output.rstrip().endswith("rules/230.ftp_password_guessing.xml")
    assert "live-runs/2026-11-26-anthropic-labs/report.md" in index

    parsed = parse_report(LAB_RECORD / "report.md", work_dir=LAB_RECORD, checkout=REPO_ROOT)
    assert (parsed.status, parsed.rule_id) == ("COMPLETE", "230")


def test_the_independent_replay_alerts_on_attack_and_is_silent_on_benign() -> None:
    replay = (LAB_RECORD / "replay.txt").read_text(encoding="utf-8")
    counts = {
        line.split()[0]: int(line.rsplit("rule230_alerts=", 1)[1])
        for line in replay.splitlines()
        if "rule230_alerts=" in line
    }

    assert "warnings_or_errors=0" in replay and "so=yes" in replay
    assert counts["attack.pcap"] >= 1 and counts["attack-session.pcap"] >= 1
    assert counts["benign.pcap"] == 0 and counts["benign-typo.pcap"] == 0
    lab_out = REPO_ROOT / "examples" / "2026-11-26-secrulegen-ftp-password-guessing" / "lab" / "230.ftp_bruteforce" / "out"
    for name in counts:
        assert (lab_out / name).is_file()


def test_every_live_run_keeps_its_generated_pcaps() -> None:
    """Each recorded run keeps the traffic it generated, next to the run or in its example bundle."""
    runs = REPO_ROOT / "docs" / "live-runs"
    example = REPO_ROOT / "examples" / "2026-11-26-secrulegen-ftp-password-guessing"
    index = (REPO_ROOT / "docs" / "live-runs.md").read_text(encoding="utf-8")
    for record in sorted(p for p in runs.iterdir() if p.is_dir()):
        where = example if record.name == "2026-11-26-anthropic-labs" else record / "bundle"
        assert list(where.rglob("*.pcap")), f"{record.name}: no generated pcap kept"
        assert f"live-runs/{record.name}/report.md" in index, f"{record.name}: not listed in docs/live-runs.md"
