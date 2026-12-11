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
    assert (result["status"], result["model"], result["rule_id"]) == (
        "PARTIAL",
        "anthropic:claude-sonnet-5-5",
        "230",
    )
    assert (
        "0 PASS /home/agent/mmt-security/rules/230.log4shell_jndi_lookup.xml"
        in compile_output
    )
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
    assert (result["status"], result["model"], result["rule_id"]) == (
        "COMPLETE",
        "anthropic:claude-sonnet-5-5",
        "230",
    )
    assert "0 PASS " in compile_output and compile_output.rstrip().endswith(
        "rules/230.ftp_password_guessing.xml"
    )
    assert "live-runs/2026-11-26-anthropic-labs/report.md" in index

    parsed = parse_report(
        LAB_RECORD / "report.md", work_dir=LAB_RECORD, checkout=REPO_ROOT
    )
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
    lab_out = (
        REPO_ROOT
        / "examples"
        / "2026-11-26-secrulegen-ftp-password-guessing"
        / "lab"
        / "230.ftp_bruteforce"
        / "out"
    )
    for name in counts:
        assert (lab_out / name).is_file()


def test_every_live_run_keeps_its_generated_pcaps() -> None:
    """Each recorded run keeps the traffic it generated, next to the run or in its example bundle."""
    runs = REPO_ROOT / "docs" / "live-runs"
    example = REPO_ROOT / "examples" / "2026-11-26-secrulegen-ftp-password-guessing"
    index = (REPO_ROOT / "docs" / "live-runs.md").read_text(encoding="utf-8")
    for record in sorted(p for p in runs.iterdir() if p.is_dir()):
        where = (
            example if record.name == "2026-11-26-anthropic-labs" else record / "bundle"
        )
        assert list(where.rglob("*.pcap")), f"{record.name}: no generated pcap kept"
        assert f"live-runs/{record.name}/report.md" in index, (
            f"{record.name}: not listed in docs/live-runs.md"
        )


LOCAL_RECORD = REPO_ROOT / "examples" / "2026-11-30-secrulegen-local-model-vllm"


def test_the_local_model_run_is_recorded_with_its_outcome() -> None:
    """#58: an unattended run with a local model (vLLM), recorded with model, context window, command and status."""
    section = (
        (REPO_ROOT / "docs" / "live-runs.md")
        .read_text(encoding="utf-8")
        .split("## Local model", 1)[1]
    )
    model = (LOCAL_RECORD / "model.md").read_text(encoding="utf-8")
    result = json.loads((LOCAL_RECORD / "result.json").read_text(encoding="utf-8"))
    summary = (LOCAL_RECORD / "summary.md").read_text(encoding="utf-8")

    assert (result["status"], result["model"], result["rule_id"]) == (
        "COMPLETE",
        "openai:montimage-dgx-spark",
        "230",
    )
    assert "secrulegen run mmt-rule-generator 'CVE-2021-44228' --unattended" in summary
    assert "context_window=131072" in summary and "no Docker socket" in summary
    assert "Final status: COMPLETE" in summary
    for name in (
        "report.md",
        "summary.md",
        "result.json",
        "compile.txt",
        "replay.txt",
        "trace.md",
        "work/questions.md",
    ):
        assert (LOCAL_RECORD / name).is_file(), f"{name} is missing"
        assert f"{LOCAL_RECORD.name}/{name}" in section, (
            f"{name}: not linked from docs/live-runs.md"
        )
    for fact in (
        "openai:montimage-dgx-spark",
        "739af1e7aac320af1682ed1e0cce369af4c5265d",  # weights revision: the digest equivalent for vLLM
        "sha256:19627342e1da2607f4db50745dca30e57d7dd0ebff06062f03fd69b43a252931",  # server image
        "--context-window 131072",
        "COMPLETE",
    ):
        assert fact in section, f"docs/live-runs.md (Local model) does not give {fact}"
    assert (
        "739af1e7aac320af1682ed1e0cce369af4c5265d" in model
        and "--served-model-name montimage-dgx-spark" in model
    )


def test_the_local_model_report_and_compile_verdict_are_recorded() -> None:
    result = json.loads((LOCAL_RECORD / "result.json").read_text(encoding="utf-8"))
    report = LOCAL_RECORD / "work" / result["report_path"].removeprefix("/out/work/")

    parsed = parse_report(report, work_dir=LOCAL_RECORD / "work", checkout=REPO_ROOT)

    assert (parsed.status, parsed.rule_id) == ("COMPLETE", "230")
    assert (LOCAL_RECORD / "report.md").read_bytes() == report.read_bytes()
    compile_output = (LOCAL_RECORD / "compile.txt").read_text(encoding="utf-8")
    assert "0 PASS " in compile_output and compile_output.rstrip().endswith(
        "rules/230.log4shell_jndi_injection.xml"
    )
    assert "<beginning" in (
        LOCAL_RECORD / "rules" / "230.log4shell_jndi_injection.xml"
    ).read_text(encoding="utf-8")


def test_the_local_model_rule_compiles_and_is_replayed_outside_the_model() -> None:
    """AC3: the rule compiles with -Werror in the independent replay, and alerts like stock rule 77."""
    replay = (LOCAL_RECORD / "replay.txt").read_text(encoding="utf-8")
    compiled = [line for line in replay.splitlines() if "compile_rule exit=" in line]
    runs = {
        line.split(":", 1)[0]: line
        for line in replay.splitlines()
        if "rule230_alerts=" in line
    }

    assert len(compiled) == 2 and all(
        "exit=0 so=yes warnings_or_errors=0" in line for line in compiled
    )
    assert all("standalone_exit=0" in line for line in runs.values())
    counts = {
        name: (
            int(line.split("rule230_alerts=", 1)[1].split()[0]),
            int(line.rsplit("rule77_alerts=", 1)[1]),
        )
        for name, line in runs.items()
    }
    assert counts["77.log4shel_ldap_uri_params_ev0_1request.pcap"][0] >= 1
    assert counts["http_1flow_p30.pcap"][0] == 0
    assert all(
        new == stock for new, stock in counts.values()
    )  # the rule is a rewrite of stock rule 77
