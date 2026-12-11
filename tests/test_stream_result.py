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
    "Preflight",
    "Intake",
    "Research",
    "Design",
    "Feasibility",
    "Write",
    "Test",
    "Integrate",
    "Report",
    "PR",
]
REPORT = """# Rule 230 — Log4Shell “JNDI” lookup <é>: PARTIAL

Detects JNDI lookups.

## Artifacts
- Rule: `rules/230.log4shell.xml`
- Test: `check/pcap/230.log4shell.pcap`, `check/expect/230.log4shell.csv`
- Comparison runs: `$WORK/compare/` (`new.txt`)
"""


def step_block(number: int, name: str) -> str:
    return (
        f"◆ Step {number} — {name}\n··········\n  Check:   √ pass\n  Result:    PASS\n"
    )


def test_stream_yields_an_event_for_each_of_the_ten_printed_steps(
    make_agent, work_dir: Path
) -> None:
    skill_md = REAL_SKILLS.resolve() / "mmt-rule-generator" / "SKILL.md"
    blocks = "\n".join(
        step_block(number, name) for number, name in enumerate(GENERATOR_STEPS)
    )
    agent = make_agent(
        [
            tool_call("read_file", file_path=str(skill_md)),
            tool_call(
                "execute",
                command="printf 'PASS compile\\nFAIL detection 0 alerts\\nRESULT FAIL\\n'",
            ),
            report_call(work_dir),
            say(blocks),
        ],
        skills_dir=REAL_SKILLS,
    )

    events = list(agent.stream("mmt-rule-generator", "CVE-2021-44228"))

    assert events[0].type == "run_started"
    assert events[-1].type == "run_finished"
    assert events[-1].data == agent.result.to_dict()
    printed = [
        (e.step, e.name, e.data["result"])
        for e in events
        if e.type == "step" and e.data["source"] == "report"
    ]
    assert printed == [
        (number, name, "PASS") for number, name in enumerate(GENERATOR_STEPS)
    ]
    assert not [
        e for e in events if e.type == "step" and e.data["source"] == "inferred"
    ]
    assert [e.name for e in events if e.type == "skill_loaded"] == [
        "mmt-rule-generator"
    ]
    assert [e.data["command"] for e in events if e.type == "command"] == [
        "printf 'PASS compile\\nFAIL detection 0 alerts\\nRESULT FAIL\\n'"
    ]
    assert [
        (e.data["status"], e.data["check"]) for e in events if e.type == "test_result"
    ] == [
        ("PASS", "compile"),
        ("FAIL", "detection 0 alerts"),
        ("FAIL", "RESULT"),
    ]


def test_a_printed_step_number_outside_the_skill_is_ignored(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent(
        [say(step_block(99, "Not a skill step")), report_call(work_dir), say("done")],
        skills_dir=REAL_SKILLS,
    )

    events = list(agent.stream("mmt-rule-generator", "an attack"))

    assert 99 not in {event.step for event in events if event.type == "step"}
    assert not [
        event
        for event in events
        if event.type == "step" and event.data["source"] == "report"
    ]


def test_steps_are_derived_from_tool_activity_for_a_skill_that_prints_no_blocks(
    make_agent, work_dir: Path
) -> None:
    skill = REAL_SKILLS.resolve() / "mmt-rule-review"
    agent = make_agent(
        [
            tool_call(
                "execute",
                command=f"python3 {skill}/scripts/validate_feedback.py --help",
            ),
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

    derived = [
        (e.step, e.name, e.data["file"])
        for e in events
        if e.type == "step" and e.data["source"] == "tool"
    ]
    assert derived == [
        (1, "Input: one sentence or a JSON report", "validate_feedback.py"),
        (3, "Audit: reproduce the complaint", "root-causes.md"),
        (4, "Review: choose a fix", "fix-options.md"),
        (6, "Verify: recall guard + regression diff", "recall_guard.sh"),
        (7, "Report and bundle", "review-report.md"),
    ]
    inferred = [
        (e.step, e.data["result"], e.data["reason"])
        for e in events
        if e.type == "step" and e.data["source"] == "inferred"
    ]
    assert [step for step, _, _ in inferred] == [0, 2, 5, 8]
    assert all(result is None and reason for _, result, reason in inferred)
    assert {e.step for e in events if e.type == "step"} == set(range(9))
    assert agent.result.status == "WONT_FIX"


def test_a_script_named_by_two_steps_counts_for_the_one_not_yet_passed(
    make_agent, work_dir: Path
) -> None:
    skill = REAL_SKILLS.resolve() / "mmt-rule-generator"
    agent = make_agent(
        [
            tool_call(
                "execute", command=f"{skill}/scripts/regression.sh --out base.txt"
            ),
            tool_call("execute", command=f"{skill}/scripts/add_check.sh"),
            tool_call(
                "execute", command=f"{skill}/scripts/regression.sh --out after.txt"
            ),
            say("done"),
        ],
        skills_dir=REAL_SKILLS,
    )

    steps = [
        e.step
        for e in agent.stream("mmt-rule-generator", "an attack")
        if e.type == "step"
    ]

    assert steps == [0, 7, 7]


def test_result_carries_the_report_status_rule_and_evidence(
    make_agent, work_dir: Path, checkout: Path
) -> None:
    (checkout / "rules").mkdir()
    (checkout / "rules" / "230.log4shell.xml").write_text(
        "<beginning/>", encoding="utf-8"
    )
    (checkout / "check" / "pcap").mkdir(parents=True)
    (checkout / "check" / "pcap" / "230.log4shell.pcap").write_bytes(b"\0")
    agent = make_agent(
        [
            tool_call(
                "execute",
                command='mkdir -p "$WORK/compare" && echo n > "$WORK/compare/new.txt" && echo r > "$WORK/regression-baseline.txt"',
            ),
            tool_call(
                "write_file", file_path=str(work_dir / "report.md"), content=REPORT
            ),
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
    assert (result.skill, result.input, result.mode, result.model) == (
        "demo-skill",
        "CVE-2021-44228",
        "unattended",
        "ScriptedModel",
    )
    assert json.loads(result.to_json()) == result.to_dict()


def test_a_run_without_a_report_ends_no_report(make_agent) -> None:
    result = make_agent([say("I am done.")]).run("demo-skill", "an attack")

    assert (result.status, result.exit_code, result.report_path) == (
        "NO_REPORT",
        4,
        None,
    )
    assert result.reason == "the run ended without writing report.md"


def test_a_report_with_a_malformed_first_line_ends_no_report(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent(
        [report_call(work_dir, "# Rule 230 - Demo attack: mostly fine"), say("done")]
    )

    result = agent.run("demo-skill", "an attack")

    assert (result.status, result.report_path) == (
        "NO_REPORT",
        str(work_dir / "report.md"),
    )
    assert (
        result.reason
        == "the first line of report.md carries no status: '# Rule 230 - Demo attack: mostly fine'"
    )


def test_a_model_failure_ends_error_with_the_message(make_agent) -> None:
    result = make_agent([]).run("demo-skill", "an attack")

    assert (result.status, result.exit_code) == ("ERROR", 5)
    assert result.reason is not None


def test_exit_codes_are_the_documented_ones() -> None:
    assert {
        s: EXIT_CODES[s]
        for s in ("COMPLETE", "PARTIAL", "BLOCKED", "WONT_FIX", "NO_REPORT", "ERROR")
    } == {
        "COMPLETE": 0,
        "PARTIAL": 1,
        "BLOCKED": 2,
        "WONT_FIX": 3,
        "NO_REPORT": 4,
        "ERROR": 5,
    }
    assert USAGE_EXIT_CODE == 64


@pytest.mark.parametrize("status", ["COMPLETE", "PARTIAL", "BLOCKED", "WONT_FIX"])
def test_each_skill_status_is_read_from_the_first_line(
    status: str, tmp_path: Path
) -> None:
    report = tmp_path / "report.md"
    report.write_text(f"# Rule 12 — Name: {status}\nbody\n", encoding="utf-8")

    assert parse_report(report, work_dir=tmp_path, checkout=tmp_path).status == status


TEMPLATE_HEADINGS = [
    (
        "mmt-rule-generator/references/final-report.md",
        "<COMPLETE | PARTIAL | BLOCKED>",
        ("COMPLETE", "PARTIAL", "BLOCKED"),
        "<id>",
    ),
    (
        "mmt-rule-review/references/review-report.md",
        "COMPLETE|PARTIAL|WONT_FIX",
        ("COMPLETE", "PARTIAL", "WONT_FIX"),
        "<id>",
    ),
    (
        "snort-rule-generator/references/final-report.md",
        "<COMPLETE | PARTIAL | BLOCKED>",
        ("COMPLETE", "PARTIAL", "BLOCKED"),
        "<sid>",
    ),
    (
        "suricata-rule-generator/references/final-report.md",
        "<COMPLETE | PARTIAL | BLOCKED>",
        ("COMPLETE", "PARTIAL", "BLOCKED"),
        "<sid>",
    ),
]
TEMPLATE_CASES = [
    (*case[:2], status, case[3]) for case in TEMPLATE_HEADINGS for status in case[2]
]


def first_line_report(tmp_path: Path, first_line: str):
    report = tmp_path / "report.md"
    report.write_text(f"{first_line}\nbody\n", encoding="utf-8")
    return parse_report(report, work_dir=tmp_path, checkout=tmp_path)


@pytest.mark.parametrize(
    ("template", "placeholder", "status", "rule_id"), TEMPLATE_CASES
)
def test_the_first_line_of_each_skill_report_template_is_read(
    template: str, placeholder: str, status: str, rule_id: str, tmp_path: Path
) -> None:
    lines = (REAL_SKILLS / template).read_text(encoding="utf-8").splitlines()
    (heading,) = [
        line for line in lines if line.startswith("# ") and placeholder in line
    ]

    parsed = first_line_report(tmp_path, heading.replace(placeholder, status))

    assert (parsed.status, parsed.rule_id) == (status, rule_id)
    assert parsed.title


EXAMPLE_REPORTS = {
    "2026-11-16-danfoss-storeview-auth-bypass": ("COMPLETE", "230"),
    "2026-11-17-broadworks-oci-xxe": ("PARTIAL", "232"),
    "2026-11-17-ocip-plugin-rule231": ("COMPLETE", "232"),
    "2026-11-18-e2e-v160-cyberlab-rerun/broadworks": ("PARTIAL", "232"),
    "2026-11-18-e2e-v160-cyberlab-rerun/danfoss": ("PARTIAL", "230"),
    "2026-11-18-snort-to-mmt-httpbrowser-ua": ("COMPLETE", "230"),
    "2026-11-18-suricata-ftp-bruteforce": ("COMPLETE", "1000001"),
    "2026-11-18-suricata-to-mmt-et-crimscanner-ua": ("COMPLETE", "230"),
    "2026-11-19-phpaftershell": ("COMPLETE", "230"),
    "2026-11-19-tii-ssrc-23": (None, None),
    "2026-11-20-cisco-expressway-cve-2026-76466": (None, None),
    "2026-11-24-review-rule1-ssh-bruteforce": ("PARTIAL", "1"),
    "2026-11-24-review-rule44-tcp-ack-scan": ("PARTIAL", "44"),
    "2026-11-24-review-rule56-syn-flood": ("PARTIAL", "56"),
    "2026-11-24-review-rule77-log4shell-fn": ("PARTIAL", "77"),
    "2026-11-25-review-rule214-a-abort-fp": ("PARTIAL", "214"),
    "2026-11-25-review-rule229-pdv-pdu-mismatch-fp": ("PARTIAL", "229"),
    "2026-11-25-review-rule25-frag-ipid0-fn": ("PARTIAL", "25"),
    "2026-11-25-review-rule40-syn-scan-fn": ("PARTIAL", "40"),
}


@pytest.mark.parametrize(("example", "expected"), EXAMPLE_REPORTS.items())
def test_the_first_line_of_each_committed_example_report_is_read(
    example: str, expected: tuple[str | None, str | None], tmp_path: Path
) -> None:
    first_line = (
        (REAL_SKILLS.parent / "examples" / example / "report.md")
        .read_text(encoding="utf-8")
        .split("\n", 1)[0]
    )

    parsed = first_line_report(tmp_path, first_line)

    assert (parsed.status, parsed.rule_id) == expected


@pytest.mark.parametrize(
    "first_line",
    [
        "# Rule 230 — Demo attack: COMPLETELY wrong",
        "# Report on rule 230: COMPLETE or PARTIAL",
        "# Rule <id> — <attack name>: <COMPLETE | PARTIAL | BLOCKED>",
        "Rule 230 is COMPLETE",
    ],
)
def test_a_first_line_without_one_clear_status_gives_none(
    first_line: str, tmp_path: Path
) -> None:
    assert first_line_report(tmp_path, first_line).status is None


def written_report(tmp_path: Path, text: str):
    report = tmp_path / "report.md"
    report.write_text(text, encoding="utf-8")
    return parse_report(report, work_dir=tmp_path, checkout=tmp_path)


def test_a_preamble_before_the_status_heading_is_skipped(tmp_path: Path) -> None:
    rule = tmp_path / "rules" / "230.log4shell_jndi_http.xml"
    rule.parent.mkdir()
    rule.write_text("<beginning/>", encoding="utf-8")
    text = (
        "PARTIAL — rules/230.log4shell_jndi_http.xml\n"
        "\n"
        "# Rule 230 — Log4Shell (CVE-2021-44228): PARTIAL\n"
        "\n"
        "Rule: `rules/230.log4shell_jndi_http.xml`\n"
    )

    parsed = written_report(tmp_path, text)

    assert (parsed.status, parsed.rule_id, parsed.title) == (
        "PARTIAL",
        "230",
        "Log4Shell (CVE-2021-44228)",
    )
    assert parsed.first_line == "# Rule 230 — Log4Shell (CVE-2021-44228): PARTIAL"
    assert parsed.rules == [str(rule.resolve())]


def test_a_status_word_outside_a_heading_is_never_used(tmp_path: Path) -> None:
    parsed = written_report(
        tmp_path, "PARTIAL — rules/230.x.xml\nThe run is COMPLETE.\n"
    )

    assert parsed.status is None
    assert parsed.first_line == "PARTIAL — rules/230.x.xml"


def test_only_the_first_heading_is_read(tmp_path: Path) -> None:
    parsed = written_report(
        tmp_path,
        "Preamble\n## Checks\n\n# Rule 230 — Demo: COMPLETE\n## Result: PARTIAL\n",
    )

    assert (parsed.status, parsed.first_line) == (None, "## Checks")


LOG4SHELL_REPORT = """# Rule 230 — Log4Shell (CVE-2021-44228) JNDI lookup in HTTP: PARTIAL

Rule path: `rules/230.log4shell_jndi_http.xml`.

## Comparison with existing rules
- `rules/77.log4shell_attack.xml` (found in Step 2; same indicator): verdict new rule adds coverage.
- `rules/222.detect_patient_data_injection.xml`: DICOM, related, not compared.

## Artifacts
- Rule: `rules/230.log4shell_jndi_http.xml`
- Test: `check/pcap/230.log4shell_jndi_http.pcap`

## Decision
Retire `rules/77.log4shell_attack.xml` after review.
"""


def checkout_rules(checkout: Path, *names: str) -> dict[str, str]:
    (checkout / "rules").mkdir(parents=True, exist_ok=True)
    paths = {}
    for name in names:
        rule = checkout / "rules" / name
        rule.write_text("<beginning/>", encoding="utf-8")
        paths[name] = str(rule.resolve())
    return paths


def test_only_the_rules_the_artifacts_section_names_are_the_runs(
    tmp_path: Path,
) -> None:
    checkout, work = tmp_path / "checkout", tmp_path / "work"
    work.mkdir()
    paths = checkout_rules(
        checkout,
        "230.log4shell_jndi_http.xml",
        "77.log4shell_attack.xml",
        "222.detect_patient_data_injection.xml",
    )
    report = work / "report.md"
    report.write_text(LOG4SHELL_REPORT, encoding="utf-8")

    parsed = parse_report(report, work_dir=work, checkout=checkout)

    assert parsed.rules == [paths["230.log4shell_jndi_http.xml"]]


def test_without_an_artifacts_section_the_rules_of_the_report_id_are_the_runs(
    tmp_path: Path,
) -> None:
    checkout, work = tmp_path / "checkout", tmp_path / "work"
    work.mkdir()
    paths = checkout_rules(
        checkout, "230.log4shell_jndi_http.xml", "77.log4shell_attack.xml"
    )
    report = work / "report.md"
    report.write_text(LOG4SHELL_REPORT.split("## Artifacts")[0], encoding="utf-8")

    parsed = parse_report(report, work_dir=work, checkout=checkout)

    assert parsed.rules == [paths["230.log4shell_jndi_http.xml"]]


def test_without_an_artifacts_section_or_an_id_every_named_rule_is_kept(
    tmp_path: Path,
) -> None:
    checkout, work = tmp_path / "checkout", tmp_path / "work"
    work.mkdir()
    paths = checkout_rules(checkout, "250.a.xml", "251.b.xml")
    report = work / "report.md"
    report.write_text(
        "# Report — two rules\n\n- `rules/250.a.xml`\n- `rules/251.b.xml`\n",
        encoding="utf-8",
    )

    parsed = parse_report(report, work_dir=work, checkout=checkout)

    assert parsed.rules == [paths["250.a.xml"], paths["251.b.xml"]]


def test_rules_beside_the_report_are_kept_whatever_the_artifacts_section_names(
    tmp_path: Path,
) -> None:
    paths = checkout_rules(
        tmp_path, "77.log4shell_attack.xml", "77.log4shell_attack.upstream.xml"
    )
    report = tmp_path / "report.md"
    report.write_text(
        "# Rule 77 — Log4Shell missed: PARTIAL\n\n## Artifacts\n- Fixed rule: `rules/77.log4shell_attack.xml`\n",
        encoding="utf-8",
    )

    parsed = parse_report(report, work_dir=tmp_path, checkout=tmp_path)

    assert parsed.rules == [
        paths["77.log4shell_attack.xml"],
        paths["77.log4shell_attack.upstream.xml"],
    ]


@pytest.mark.parametrize(
    ("example", "expected"),
    [
        (
            "2026-11-16-danfoss-storeview-auth-bypass",
            {"230.danfoss_storeview_auth_bypass.xml"},
        ),
        (
            "2026-11-24-review-rule77-log4shell-fn",
            {"77.log4shell_attack.xml", "77.log4shell_attack.upstream.xml"},
        ),
    ],
)
def test_the_rules_of_committed_example_reports_stay_right(
    example: str, expected: set[str], tmp_path: Path
) -> None:
    bundle = REAL_SKILLS.parent / "examples" / example

    parsed = parse_report(bundle / "report.md", work_dir=tmp_path, checkout=tmp_path)

    assert {Path(rule).name for rule in parsed.rules} == expected


def test_report_is_found_in_a_directory_the_run_created_under_the_work_dir(
    tmp_path: Path,
) -> None:
    start = time.time()
    nested = tmp_path / "work" / "mmt-rule-generator" / "20261125-101010"
    nested.mkdir(parents=True)
    (nested / "report.md").write_text("# Rule 1 — N: COMPLETE\n", encoding="utf-8")

    assert (
        find_report(tmp_path / "work", tmp_path, since=start - 1)
        == nested / "report.md"
    )


def test_report_of_a_review_bundle_is_found_under_the_checkout_examples(
    tmp_path: Path,
) -> None:
    start = time.time()
    bundle = tmp_path / "checkout" / "examples" / "2026-11-25-review-rule1-x"
    bundle.mkdir(parents=True)
    (bundle / "report.md").write_text("# Rule 1 — N: WONT_FIX\n", encoding="utf-8")
    (tmp_path / "work").mkdir()

    assert (
        find_report(tmp_path / "work", tmp_path / "checkout", since=start - 1)
        == bundle / "report.md"
    )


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
    skills_dir: Path,
    checkout: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    api_work, cli_work = tmp_path / "api-work", tmp_path / "cli-work"

    def script(work: Path) -> list:
        # The first turn answers the CLI's model preflight, which a string model always gets.
        return [
            tool_call(
                "execute",
                command="mkdir -p rules && echo '<beginning/>' > rules/230.demo.xml",
            ),
            tool_call(
                "write_file",
                file_path=str(work / "report.md"),
                content="# Rule 230 — Demo: COMPLETE\n\n- Rule: `rules/230.demo.xml`\n",
            ),
            say("done"),
        ]

    with RuleAgent(
        scripted_model(script(api_work)),
        checkout=checkout,
        work_dir=api_work,
        skills_dir=skills_dir,
        mode="unattended",
    ) as agent:
        api = agent.run("demo-skill", "CVE-2021-44228").to_dict()

    monkeypatch.setattr(
        "secrulegen.agent.resolve_model",
        lambda model, **options: scripted_model(
            [tool_call("_ping", value="ok"), *script(cli_work)]
        ),
    )
    code = main(
        [
            "run",
            "demo-skill",
            "CVE-2021-44228",
            "--unattended",
            "--json",
            "--model",
            "stub:model",
            "--checkout",
            str(checkout),
            "--work",
            str(cli_work),
            "--skills",
            str(skills_dir),
        ]
    )
    cli = json.loads(capsys.readouterr().out)

    assert code == api["exit_code"] == 0
    varying = {"work_dir", "thread_id", "report_path", "model"}
    assert {k: v for k, v in cli.items() if k not in varying} == {
        k: v for k, v in api.items() if k not in varying
    }
    assert cli["rules"] == [str(checkout / "rules" / "230.demo.xml")]
    assert cli["report_path"] == str(cli_work.resolve() / "report.md")
    assert cli["model"] == "stub:model"
