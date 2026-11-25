"""AC9, AC10 and amendments B5/B11: stream events, the typed result, report lookup and exit codes."""

from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path

import pytest
from helpers import REAL_SKILLS, report_call

from secrulegen import EXIT_CODES, USAGE_EXIT_CODE, RuleAgent, UsageError
from secrulegen.cli import main
from secrulegen.result import find_report, parse_report
from secrulegen.testing import say, scripted_model, tool_call

GENERATOR_STEPS = [
    "Preflight", "Intake", "Research", "Design", "Feasibility", "Write", "Test", "Integrate", "Report", "PR",
]
REPORT = """# Rule 230 — Log4Shell “JNDI” lookup <é>: PARTIAL

Detects JNDI lookups.

## Artifacts
- Rule: `rules/230.log4shell.xml`
- Test: `check/pcap/230.log4shell.pcap`, `check/expect/230.log4shell.csv`
- Comparison runs: `$WORK/compare/` (`new.txt`)
"""


def step_block(number: int, name: str) -> str:
    return f"◆ Step {number} — {name}\n··········\n  Check:   √ pass\n  Result:    PASS\n"


def test_stream_yields_an_event_for_each_of_the_ten_printed_steps(make_agent, work_dir: Path) -> None:
    skill_md = REAL_SKILLS.resolve() / "mmt-rule-generator" / "SKILL.md"
    blocks = "\n".join(step_block(number, name) for number, name in enumerate(GENERATOR_STEPS))
    agent = make_agent(
        [
            tool_call("read_file", file_path=str(skill_md)),
            tool_call("execute", command="printf 'PASS compile\\nFAIL detection 0 alerts\\nRESULT FAIL\\n'"),
            report_call(work_dir),
            say(blocks),
        ],
        skills_dir=REAL_SKILLS,
    )

    events = list(agent.stream("mmt-rule-generator", "CVE-2021-44228"))

    assert events[0].type == "run_started"
    assert events[-1].type == "run_finished"
    assert events[-1].data == agent.result.to_dict()
    printed = [(e.step, e.name, e.data["result"]) for e in events if e.type == "step" and e.data["source"] == "report"]
    assert printed == [(number, name, "PASS") for number, name in enumerate(GENERATOR_STEPS)]
    assert [e.name for e in events if e.type == "skill_loaded"] == ["mmt-rule-generator"]
    assert [e.data["command"] for e in events if e.type == "command"] == ["printf 'PASS compile\\nFAIL detection 0 alerts\\nRESULT FAIL\\n'"]
    assert [(e.data["status"], e.data["check"]) for e in events if e.type == "test_result"] == [
        ("PASS", "compile"),
        ("FAIL", "detection 0 alerts"),
        ("FAIL", "RESULT"),
    ]


def test_steps_are_derived_from_tool_activity_for_a_skill_that_prints_no_blocks(make_agent, work_dir: Path) -> None:
    skill = REAL_SKILLS.resolve() / "mmt-rule-review"
    agent = make_agent(
        [
            tool_call("execute", command=f"python3 {skill}/scripts/validate_feedback.py --help"),
            tool_call("read_file", file_path=f"{skill}/references/root-causes.md"),
            tool_call("read_file", file_path=f"{skill}/references/fix-options.md"),
            tool_call("execute", command=f"{skill}/scripts/recall_guard.sh --help"),
            tool_call("read_file", file_path=f"{skill}/references/review-report.md"),
            report_call(work_dir, "# Rule 1 — SSH brute force: WONT_FIX"),
            say("done"),
        ],
        skills_dir=REAL_SKILLS,
    )

    events = list(agent.stream("mmt-rule-review", "rule 1 fires on git over ssh"))

    derived = [(e.step, e.name, e.data["file"]) for e in events if e.type == "step"]
    assert derived == [
        (1, "Input: one sentence or a JSON report", "validate_feedback.py"),
        (3, "Audit: reproduce the complaint", "root-causes.md"),
        (4, "Review: choose a fix", "fix-options.md"),
        (6, "Verify: recall guard + regression diff", "recall_guard.sh"),
        (7, "Report and bundle", "review-report.md"),
    ]
    assert all(e.data["source"] == "tool" for e in events if e.type == "step")
    assert agent.result.status == "WONT_FIX"


def test_a_script_named_by_two_steps_counts_for_the_one_not_yet_passed(make_agent, work_dir: Path) -> None:
    skill = REAL_SKILLS.resolve() / "mmt-rule-generator"
    agent = make_agent(
        [
            tool_call("execute", command=f"{skill}/scripts/regression.sh --out base.txt"),
            tool_call("execute", command=f"{skill}/scripts/add_check.sh"),
            tool_call("execute", command=f"{skill}/scripts/regression.sh --out after.txt"),
            say("done"),
        ],
        skills_dir=REAL_SKILLS,
    )

    steps = [e.step for e in agent.stream("mmt-rule-generator", "an attack") if e.type == "step"]

    assert steps == [0, 7, 7]


def test_result_carries_the_report_status_rule_and_evidence(make_agent, work_dir: Path, checkout: Path) -> None:
    (checkout / "rules").mkdir()
    (checkout / "rules" / "230.log4shell.xml").write_text("<beginning/>", encoding="utf-8")
    (checkout / "check" / "pcap").mkdir(parents=True)
    (checkout / "check" / "pcap" / "230.log4shell.pcap").write_bytes(b"\0")
    agent = make_agent(
        [
            tool_call("execute", command='mkdir -p "$WORK/compare" && echo n > "$WORK/compare/new.txt" && echo r > "$WORK/regression-baseline.txt"'),
            tool_call("write_file", file_path=str(work_dir / "report.md"), content=REPORT),
            say("done"),
        ]
    )

    result = agent.run("demo-skill", "CVE-2021-44228")

    assert result.status == "PARTIAL"
    assert result.exit_code == 1
    assert (result.rule_id, result.title) == ("230", "Log4Shell “JNDI” lookup <é>")
    assert result.report_path == str(work_dir / "report.md")
    assert result.rules == [str(checkout / "rules" / "230.log4shell.xml")]
    assert result.evidence == [
        str(checkout / "check" / "pcap" / "230.log4shell.pcap"),
        str(work_dir / "compare"),
        str(work_dir / "regression-baseline.txt"),
        str(work_dir / "compare" / "new.txt"),
    ]
    assert (result.skill, result.input, result.mode, result.model) == ("demo-skill", "CVE-2021-44228", "unattended", "ScriptedModel")
    assert json.loads(result.to_json()) == result.to_dict()


def test_a_run_without_a_report_ends_no_report(make_agent) -> None:
    result = make_agent([say("I am done.")]).run("demo-skill", "an attack")

    assert (result.status, result.exit_code, result.report_path) == ("NO_REPORT", 4, None)
    assert result.reason == "the run ended without writing report.md"


def test_a_report_with_a_malformed_first_line_ends_no_report(make_agent, work_dir: Path) -> None:
    agent = make_agent([report_call(work_dir, "# Rule 230 - Demo attack: mostly fine"), say("done")])

    result = agent.run("demo-skill", "an attack")

    assert (result.status, result.report_path) == ("NO_REPORT", str(work_dir / "report.md"))
    assert result.reason == "the first line of report.md carries no status: '# Rule 230 - Demo attack: mostly fine'"


def test_a_model_failure_ends_error_with_the_message(make_agent) -> None:
    result = make_agent([]).run("demo-skill", "an attack")

    assert (result.status, result.exit_code) == ("ERROR", 5)
    assert result.reason is not None


def test_exit_codes_are_the_documented_ones() -> None:
    assert {s: EXIT_CODES[s] for s in ("COMPLETE", "PARTIAL", "BLOCKED", "WONT_FIX", "NO_REPORT", "ERROR")} == {
        "COMPLETE": 0,
        "PARTIAL": 1,
        "BLOCKED": 2,
        "WONT_FIX": 3,
        "NO_REPORT": 4,
        "ERROR": 5,
    }
    assert USAGE_EXIT_CODE == 64


@pytest.mark.parametrize("status", ["COMPLETE", "PARTIAL", "BLOCKED", "WONT_FIX"])
def test_each_skill_status_is_read_from_the_first_line(status: str, tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text(f"# Rule 12 — Name: {status}\nbody\n", encoding="utf-8")

    assert parse_report(report, work_dir=tmp_path, checkout=tmp_path).status == status


def test_report_is_found_in_a_directory_the_run_created_under_the_work_dir(tmp_path: Path) -> None:
    start = time.time()
    nested = tmp_path / "work" / "mmt-rule-generator" / "20261125-101010"
    nested.mkdir(parents=True)
    (nested / "report.md").write_text("# Rule 1 — N: COMPLETE\n", encoding="utf-8")

    assert find_report(tmp_path / "work", tmp_path, since=start - 1) == nested / "report.md"


def test_report_of_a_review_bundle_is_found_under_the_checkout_examples(tmp_path: Path) -> None:
    start = time.time()
    bundle = tmp_path / "checkout" / "examples" / "2026-11-25-review-rule1-x"
    bundle.mkdir(parents=True)
    (bundle / "report.md").write_text("# Rule 1 — N: WONT_FIX\n", encoding="utf-8")
    (tmp_path / "work").mkdir()

    assert find_report(tmp_path / "work", tmp_path / "checkout", since=start - 1) == bundle / "report.md"


def test_a_report_older_than_the_run_is_ignored(tmp_path: Path) -> None:
    stale = tmp_path / "report.md"
    stale.write_text("# Rule 1 — N: COMPLETE\n", encoding="utf-8")
    os.utime(stale, (1_000_000, 1_000_000))

    assert find_report(tmp_path, tmp_path, since=time.time() - 60) is None


def test_arun_returns_the_same_result_as_run(make_agent, work_dir: Path) -> None:
    agent = make_agent([report_call(work_dir), say("done")])

    result = asyncio.run(agent.arun("demo-skill", "an attack"))

    assert result.status == "COMPLETE"
    assert result == agent.result


def test_result_before_any_run_is_a_usage_error(make_agent) -> None:
    with pytest.raises(UsageError, match="no run has finished"):
        _ = make_agent([]).result


def test_a_script_using_only_the_public_api_reproduces_the_cli_result(
    skills_dir: Path, checkout: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    api_work, cli_work = tmp_path / "api-work", tmp_path / "cli-work"

    def script(work: Path) -> list:
        # The first turn answers the CLI's model preflight, which a string model always gets.
        return [
            tool_call("execute", command="mkdir -p rules && echo '<beginning/>' > rules/230.demo.xml"),
            tool_call("write_file", file_path=str(work / "report.md"), content="# Rule 230 — Demo: COMPLETE\n\n- Rule: `rules/230.demo.xml`\n"),
            say("done"),
        ]

    with RuleAgent(scripted_model(script(api_work)), checkout=checkout, work_dir=api_work, skills_dir=skills_dir, mode="unattended") as agent:
        api = agent.run("demo-skill", "CVE-2021-44228").to_dict()

    monkeypatch.setattr("secrulegen.agent.resolve_model", lambda model, **options: scripted_model([tool_call("_ping", value="ok"), *script(cli_work)]))
    code = main(["run", "demo-skill", "CVE-2021-44228", "--unattended", "--json", "--model", "stub:model",
                 "--checkout", str(checkout), "--work", str(cli_work), "--skills", str(skills_dir)])
    cli = json.loads(capsys.readouterr().out)

    assert code == api["exit_code"] == 0
    varying = {"work_dir", "thread_id", "report_path", "model"}
    assert {k: v for k, v in cli.items() if k not in varying} == {k: v for k, v in api.items() if k not in varying}
    assert cli["rules"] == [str(checkout / "rules" / "230.demo.xml")]
    assert cli["report_path"] == str(cli_work.resolve() / "report.md")
    assert cli["model"] == "stub:model"
