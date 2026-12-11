"""#70: a reported COMPLETE is checked by the runner, outside the model."""

from __future__ import annotations

import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from helpers import DEMO_SKILL, REAL_SKILLS, REPO_ROOT, write_skill

from secrulegen.result import parse_report
from secrulegen.testing import say, tool_call
from secrulegen.verify import (
    ReportCheck,
    check_complete,
    checked_status,
    checks_table_rows,
    compile_with_checkout,
)

GENERATOR = REAL_SKILLS / "mmt-rule-generator"
LOCAL_RECORD = REPO_ROOT / "examples" / "2026-11-30-secrulegen-local-model-vllm"
LAB_RECORD = REPO_ROOT / "docs" / "live-runs" / "2026-11-26-anthropic-labs"


def recorded_compiler(record: Path):
    """The -Werror verdict live_run.sh recorded in compile.txt, per rule file name."""
    verdicts = {}
    for line in (record / "compile.txt").read_text(encoding="utf-8").splitlines():
        _, verdict, rule = line.split(maxsplit=2)
        verdicts[Path(rule).name] = verdict == "PASS"

    def compile_rule(rule: Path) -> tuple[bool, str]:
        return verdicts.get(rule.name, False), "recorded in compile.txt"

    return compile_rule


def recorded_docker(record: Path) -> bool:
    return "host Docker socket mounted" in (record / "summary.md").read_text(
        encoding="utf-8"
    )


def by_name(checks: list[ReportCheck]) -> dict[str, ReportCheck]:
    return {check.name: check for check in checks}


def test_the_58_report_is_not_a_checked_complete() -> None:
    result = json.loads((LOCAL_RECORD / "result.json").read_text(encoding="utf-8"))
    report = LOCAL_RECORD / "work" / result["report_path"].removeprefix("/out/work/")
    parsed = parse_report(report, work_dir=LOCAL_RECORD / "work", checkout=REPO_ROOT)
    rules = sorted((LOCAL_RECORD / "rules").glob("*.xml"))

    checks = check_complete(
        report,
        rules,
        skill_dir=GENERATOR,
        compile_rule=recorded_compiler(LOCAL_RECORD),
        docker=recorded_docker(LOCAL_RECORD),
    )

    assert parsed.status == "COMPLETE"
    assert checked_status(parsed.status, checks) == "PARTIAL"
    named = by_name(checks)
    assert [check.name for check in checks if check.passed is False] == ["docker"]
    assert "at most PARTIAL" in named["docker"].detail
    assert (
        named["compile"].passed,
        named["attack_signal"].passed,
        named["checks_table"].passed,
    ) == (True, True, True)


def test_the_57_report_is_a_checked_complete() -> None:
    report = LAB_RECORD / "report.md"
    parsed = parse_report(report, work_dir=LAB_RECORD, checkout=REPO_ROOT)
    rules = sorted((LAB_RECORD / "rules").glob("*.xml"))

    checks = check_complete(
        report,
        rules,
        skill_dir=GENERATOR,
        compile_rule=recorded_compiler(LAB_RECORD),
        docker=recorded_docker(LAB_RECORD),
        legacy_reports=True,
    )

    assert parsed.status == "COMPLETE"
    assert checked_status(parsed.status, checks) == "COMPLETE"
    named = by_name(checks)
    assert (
        named["compile"].passed,
        named["checks_table"].passed,
        named["docker"].passed,
    ) == (True, True, True)
    # The #57 report predates the labelled attack-and-signal explanation (#62, #51): skipped, not passed,
    # only because the caller asks for legacy reports.
    assert named["attack_signal"].passed is None
    assert named["attack_signal"].detail.startswith("skipped")


REPORT = """# Rule 230 — Demo attack: COMPLETE

## Checks
| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Compile (-Werror) + lint | `test_rule.sh` | built | PASS |
| Detection | `attack.pcap` | 1 alert | {detection} |
| False positives | `benign.pcap` | 0 alerts | {fp} |
| External traces | none | none found | — (none found) |

## Artifacts
- Rule: `rules/230.demo.xml`
"""


def write_report(tmp_path: Path, detection: str = "PASS", fp: str = "PASS") -> Path:
    report = tmp_path / "report.md"
    report.write_text(REPORT.format(detection=detection, fp=fp), encoding="utf-8")
    return report


def passing(rule: Path) -> tuple[bool, str]:
    return True, "ok"


def test_an_untested_or_failing_row_is_named(tmp_path: Path) -> None:
    report = write_report(tmp_path, detection="UNTESTED", fp="FAIL")
    rule = tmp_path / "230.demo.xml"
    rule.write_text("<beginning/>", encoding="utf-8")

    named = by_name(
        check_complete(
            report, [rule], skill_dir=GENERATOR, compile_rule=passing, docker=True
        )
    )

    assert named["checks_table"].passed is False
    assert named["checks_table"].detail == "Detection: UNTESTED; False positives: FAIL"


def test_a_clean_table_passes_and_informational_rows_do_not_count(
    tmp_path: Path,
) -> None:
    rows = checks_table_rows(write_report(tmp_path).read_text(encoding="utf-8"))

    assert rows == [
        ("Compile (-Werror) + lint", "PASS"),
        ("Detection", "PASS"),
        ("False positives", "PASS"),
        ("External traces", "— (none found)"),
    ]


def test_a_report_without_checks_table_or_rules_fails(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text("# Rule 230 — Demo attack: COMPLETE\n", encoding="utf-8")

    named = by_name(
        check_complete(
            report, [], skill_dir=GENERATOR, compile_rule=passing, docker=True
        )
    )

    assert named["checks_table"] == ReportCheck(
        "checks_table", False, "the report has no Checks table"
    )
    assert named["compile"] == ReportCheck(
        "compile", False, "the report lists no rule file that exists"
    )
    assert checked_status("COMPLETE", list(named.values())) == "PARTIAL"


def test_a_new_complete_report_without_explanation_is_partial(tmp_path: Path) -> None:
    rule = tmp_path / "230.demo.xml"
    rule.write_text("<beginning/>", encoding="utf-8")

    checks = check_complete(
        write_report(tmp_path),
        [rule],
        skill_dir=GENERATOR,
        compile_rule=passing,
        docker=True,
    )

    assert checked_status("COMPLETE", checks) == "PARTIAL"
    assert [check.name for check in checks if check.passed is False] == [
        "attack_signal"
    ]
    assert by_name(checks)["attack_signal"].detail.startswith(
        "the report has no attack-and-signal explanation"
    )


def test_legacy_reports_skip_the_attack_signal_check_only_when_asked(
    tmp_path: Path,
) -> None:
    named = by_name(
        check_complete(
            write_report(tmp_path),
            [],
            skill_dir=GENERATOR,
            compile_rule=passing,
            docker=True,
            legacy_reports=True,
        )
    )

    assert named["attack_signal"].passed is None
    assert named["attack_signal"].detail.startswith("skipped")


def test_a_rule_that_fails_to_compile_is_named(tmp_path: Path) -> None:
    rules = [tmp_path / "230.good.xml", tmp_path / "231.bad.xml"]

    def compile_rule(rule: Path) -> tuple[bool, str]:
        return (rule.name != "231.bad.xml"), "warning: unused variable"

    named = by_name(
        check_complete(
            write_report(tmp_path),
            rules,
            skill_dir=GENERATOR,
            compile_rule=compile_rule,
            docker=True,
        )
    )

    assert named["compile"] == ReportCheck(
        "compile", False, "231.bad.xml: warning: unused variable"
    )


def test_a_failing_attack_signal_check_is_named(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text(
        REPORT.format(detection="PASS", fp="PASS")
        + "\n## How the attack works\n\n**Attack.** x\n",
        encoding="utf-8",
    )
    rule = tmp_path / "230.demo.xml"
    rule.write_text("<beginning/>", encoding="utf-8")

    named = by_name(
        check_complete(
            report, [rule], skill_dir=GENERATOR, compile_rule=passing, docker=True
        )
    )

    assert named["attack_signal"].passed is False
    assert named["attack_signal"].detail.startswith(
        "RESULT FAIL: report.md [section]: **Attack.** "
    )
    assert "**Signal.** missing or empty" in named["attack_signal"].detail


@pytest.mark.parametrize("label", ["**Attack.**", "- **attack** x", "**References.**"])
def test_any_explanation_label_runs_the_attack_signal_check(
    tmp_path: Path, label: str
) -> None:
    report = tmp_path / "report.md"
    report.write_text(
        REPORT.format(detection="PASS", fp="PASS") + f"\n{label} x\n", encoding="utf-8"
    )

    named = by_name(
        check_complete(
            report, [], skill_dir=GENERATOR, compile_rule=passing, docker=True
        )
    )

    assert named["attack_signal"].passed is False
    assert named["attack_signal"].detail.startswith("check_attack_signal.py exited 1: ")


def test_a_check_that_raises_is_a_failed_check(tmp_path: Path) -> None:
    def broken(rule: Path) -> tuple[bool, str]:
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

    named = by_name(
        check_complete(
            write_report(tmp_path),
            [tmp_path / "230.demo.xml"],
            skill_dir=GENERATOR,
            compile_rule=broken,
            docker=True,
        )
    )

    assert named["compile"].passed is False
    assert named["compile"].detail.startswith("the check raised UnicodeDecodeError")
    assert named["checks_table"].passed is True


def test_status_words_are_read_in_any_case_and_informational_rows_are_left_out(
    tmp_path: Path,
) -> None:
    report = write_report(tmp_path, detection="Untested")
    report.write_text(
        report.read_text(encoding="utf-8").replace("— (none found)", "UNTESTED"),
        encoding="utf-8",
    )

    named = by_name(
        check_complete(
            report, [], skill_dir=GENERATOR, compile_rule=passing, docker=True
        )
    )

    assert named["checks_table"].detail == "Detection: Untested"


def test_a_checks_heading_without_rows_is_named(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text(
        "# Rule 230 — Demo attack: COMPLETE\n\n## Checks\n\nnone\n", encoding="utf-8"
    )

    named = by_name(
        check_complete(
            report, [], skill_dir=GENERATOR, compile_rule=passing, docker=True
        )
    )

    assert named["checks_table"].detail == "the report's Checks table has no rows"


def test_compile_with_checkout_without_compile_rule_fails(tmp_path: Path) -> None:
    assert compile_with_checkout(tmp_path)(tmp_path / "230.demo.xml") == (
        False,
        f"compile_rule not found in {tmp_path}",
    )


def test_compile_with_checkout_reads_the_so_and_the_log(tmp_path: Path) -> None:
    binary = tmp_path / "compile_rule"
    binary.write_text(
        '#!/bin/sh\ncase "$2" in *warn*) echo "x.c:1: warning: unused";; esac\ntouch "$1"\n',
        encoding="utf-8",
    )
    binary.chmod(binary.stat().st_mode | stat.S_IEXEC)
    compile_rule = compile_with_checkout(tmp_path)

    assert compile_rule(tmp_path / "230.ok.xml") == (True, "built, no warning")
    assert compile_rule(tmp_path / "231.warn.xml") == (False, "x.c:1: warning: unused")


def test_only_a_reported_complete_gets_a_checked_status() -> None:
    failed = [ReportCheck("docker", False, "no daemon")]
    assert checked_status("PARTIAL", failed) is None
    assert checked_status("COMPLETE", []) is None
    assert (
        checked_status("COMPLETE", [ReportCheck("attack_signal", None, "skipped")])
        == "COMPLETE"
    )


def test_a_run_keeps_the_reported_status_and_adds_the_checks(
    make_agent, tmp_path: Path, work_dir: Path
) -> None:
    skills = tmp_path / "gen-skills"
    write_skill(
        skills / "mmt-rule-generator",
        DEMO_SKILL.replace("name: demo-skill", "name: mmt-rule-generator"),
    )
    agent = make_agent(
        [
            tool_call(
                "write_file",
                file_path=str(work_dir / "report.md"),
                content="# Rule 230 — Demo attack: COMPLETE\n",
            ),
            say("done"),
        ],
        skills_dir=skills,
    )

    result = agent.run("mmt-rule-generator", "x")

    assert (result.status, result.exit_code, result.checked_status) == (
        "COMPLETE",
        0,
        "PARTIAL",
    )
    assert [check["name"] for check in result.checks] == [
        "compile",
        "attack_signal",
        "checks_table",
        "docker",
    ]
    assert {check["name"] for check in result.checks if check["passed"] is False} == {
        "compile",
        "attack_signal",
        "checks_table",
        "docker",
    }
    assert result.to_dict()["checked_status"] == "PARTIAL"


def test_a_skill_without_checks_reports_none(make_agent, work_dir: Path) -> None:
    agent = make_agent(
        [
            tool_call(
                "write_file",
                file_path=str(work_dir / "report.md"),
                content="# Rule 230 — Demo: COMPLETE\n",
            ),
            say("done"),
        ]
    )

    result = agent.run("demo-skill", "x")

    assert (result.status, result.checked_status, result.checks) == (
        "COMPLETE",
        None,
        [],
    )


def test_live_run_writes_the_reported_and_the_checked_status(tmp_path: Path) -> None:
    script = (REPO_ROOT / "scripts" / "live_run.sh").read_text(encoding="utf-8")
    reader = script.split('--entrypoint python3 "$IMAGE" -c \'\n', 1)[1].split(
        "\n' <", 1
    )[0]
    result = {
        "status": "COMPLETE",
        "report_path": "/out/work/report.md",
        "checked_status": "PARTIAL",
        "checks": [
            {"name": "compile", "passed": True, "detail": "ok"},
            {"name": "docker", "passed": False, "detail": "no daemon"},
        ],
    }

    done = subprocess.run(
        [sys.executable, "-c", reader],
        input=json.dumps(result),
        capture_output=True,
        text=True,
        check=True,
    )

    assert done.stdout.splitlines() == [
        "COMPLETE",
        "/out/work/report.md",
        "PARTIAL, failed: docker (no daemon)",
    ]
    assert (
        "- Reported status: $status" in script
        and "- Checked status: ${checked:-not checked" in script
    )


@pytest.mark.parametrize("record", [LOCAL_RECORD, LAB_RECORD])
def test_recorded_compile_verdicts_cover_the_recorded_rules(record: Path) -> None:
    assert all(
        recorded_compiler(record)(rule)[0] for rule in (record / "rules").glob("*.xml")
    )
