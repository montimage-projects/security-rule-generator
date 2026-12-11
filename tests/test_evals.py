"""AC7 and amendments B7/B7+: evals run per model in a fresh sandbox and produce a results table."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from helpers import REAL_SKILLS

from secrulegen import RuleAgent, UsageError, run_evals
from secrulegen.cli import main
from secrulegen.evals import (
    SKIP_FIXTURE,
    SKIP_NEGATIVE,
    load_cases,
    remove_ground_truth,
)
from secrulegen.testing import say, scripted_model, tool_call

EXPECT_LINE_13 = '10,0,"",1650893426,13,"detected","evasion","Data in SYN packet.",{}\n'
EXPECT_LINE_19 = '10,0,"",1650893426,19,"detected","attack","SQLi",{}\n'


def make_checkout(root: Path, *, git: bool) -> Path:
    repo = root / "mmt-security"
    for folder in ("rules", "check/expect", "check/pcap", "test/xml"):
        (repo / folder).mkdir(parents=True)
    (repo / "rules" / "13.datainSYN.xml").write_text("<beginning/>", encoding="utf-8")
    (repo / "rules" / "13.datainSYN.so").write_bytes(b"\x7fELF")
    (repo / "rules" / "19.sqli.xml").write_text("<beginning/>", encoding="utf-8")
    (repo / "test" / "xml" / "13.datainSYN.xml").write_text(
        "<beginning/>", encoding="utf-8"
    )
    (repo / "check" / "expect" / "13.data_in_SYN.csv").write_text(
        EXPECT_LINE_13 + EXPECT_LINE_19, encoding="utf-8"
    )
    (repo / "compile_rule").write_text("#!/bin/sh\n", encoding="utf-8")
    if git:
        (repo / ".gitignore").write_text("compile_rule\n*.so\n", encoding="utf-8")
        for command in (
            ["init", "-q"],
            ["add", "-A"],
            [
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.org",
                "commit",
                "-q",
                "-m",
                "init",
            ],
        ):
            subprocess.run(["git", "-C", str(repo), *command], check=True)
    return repo


def classification(skill: str) -> dict[str, str | None]:
    return {case.id: case.skip_reason for case in load_cases(REAL_SKILLS / skill)}


def test_every_rule_generator_case_is_classified() -> None:
    assert classification("mmt-rule-generator") == {
        "1": None,
        "2": None,
        "3": None,
        "4": None,
        "5": None,
        "6": SKIP_NEGATIVE,
        "7": None,
        "8": None,
        "9": None,
        "10": None,
        "11": None,
    }


def test_every_rule_review_case_is_classified() -> None:
    assert classification("mmt-rule-review") == {
        "1": None,
        "2": SKIP_FIXTURE,
        "3": None,
        "4": None,
        "5": SKIP_FIXTURE,
        "6": SKIP_FIXTURE,
        "7": SKIP_NEGATIVE,
        "8": SKIP_NEGATIVE,
    }


def test_a_slash_prompt_becomes_the_run_input_and_expected_statuses_come_from_the_case() -> (
    None
):
    cases = {case.id: case for case in load_cases(REAL_SKILLS / "mmt-rule-generator")}

    assert cases["2"].input == "CVE-2021-44228"
    assert cases["2"].expected_statuses == ("COMPLETE",)
    assert cases["5"].expected_statuses == ("BLOCKED",)
    review = {case.id: case for case in load_cases(REAL_SKILLS / "mmt-rule-review")}
    assert review["1"].expected_statuses == ("COMPLETE", "PARTIAL")
    assert review["3"].expected_statuses == ("PARTIAL",)
    assert cases["1"].ground_truth is not None
    assert cases["1"].ground_truth["rule"] == "rules/13.datainSYN.xml"


def test_a_provided_fixture_makes_a_described_case_runnable(tmp_path: Path) -> None:
    skill = tmp_path / "my-skill"
    (skill / "evals" / "fixtures" / "2").mkdir(parents=True)
    (skill / "evals" / "fixtures" / "2" / "feedback.json").write_text(
        '{"schema_version": 1}', encoding="utf-8"
    )
    cases = [
        {
            "id": 1,
            "kind": "edge",
            "prompt": "/my-skill feedback.json",
            "expected_output": "",
            "files": [{"path": "feedback.json", "content": "A report in prose."}],
            "expectations": [],
        },
        {
            "id": 2,
            "kind": "edge",
            "prompt": "/my-skill feedback.json",
            "expected_output": "",
            "files": [{"path": "feedback.json", "content": "A report in prose."}],
            "expectations": [],
        },
        {
            "id": 3,
            "kind": "edge",
            "prompt": "/my-skill <any complaint>",
            "expected_output": "",
            "files": [],
            "expectations": [],
        },
        {
            "id": 4,
            "kind": "edge",
            "prompt": "/my-skill f.json",
            "expected_output": "",
            "files": [{"path": "f.json", "content": '{"a": "<b> é"}'}],
            "expectations": [],
        },
    ]
    (skill / "evals" / "evals.json").write_text(
        json.dumps({"skill_name": "my-skill", "evals": cases}), encoding="utf-8"
    )

    loaded = {case.id: case for case in load_cases(skill)}

    assert {i: c.skip_reason for i, c in loaded.items()} == {
        "1": SKIP_FIXTURE,
        "2": None,
        "3": SKIP_FIXTURE,
        "4": None,
    }
    assert loaded["2"].fixtures == {"feedback.json": '{"schema_version": 1}'}
    assert loaded["4"].fixtures == {"f.json": '{"a": "<b> é"}'}


def test_ground_truth_removal_takes_the_rule_its_binary_its_test_copy_and_its_expect_lines(
    tmp_path: Path,
) -> None:
    repo = make_checkout(tmp_path, git=False)

    removed = remove_ground_truth(repo, {"rule": "rules/13.datainSYN.xml", "id": 13})

    assert removed == [
        "rules/13.datainSYN.xml",
        "rules/13.datainSYN.so",
        "test/xml/13.datainSYN.xml",
        "check/expect/13.data_in_SYN.csv: 1 line(s) of rule 13",
    ]
    assert not (repo / "rules" / "13.datainSYN.xml").exists()
    assert (repo / "rules" / "19.sqli.xml").exists()
    assert (repo / "check" / "expect" / "13.data_in_SYN.csv").read_text(
        encoding="utf-8"
    ) == EXPECT_LINE_19


def test_ground_truth_outside_the_sandbox_is_refused(tmp_path: Path) -> None:
    repo = make_checkout(tmp_path, git=False)
    (tmp_path / "outside.xml").write_text("keep", encoding="utf-8")

    with pytest.raises(UsageError, match="leaves the sandbox checkout"):
        remove_ground_truth(repo, {"rule": "../outside.xml", "id": 1})

    assert (tmp_path / "outside.xml").read_text(encoding="utf-8") == "keep"


@pytest.mark.parametrize("git", [True, False], ids=["git-worktree", "directory-copy"])
def test_eval_runs_each_case_per_model_in_a_fresh_sandbox_and_writes_the_table(
    tmp_path: Path, git: bool
) -> None:
    repo = make_checkout(tmp_path, git=git)
    seen: list[tuple[str, Path, bool, bool]] = []

    def factory(model: str, sandbox: Path, work_dir: Path) -> RuleAgent:
        seen.append(
            (
                model,
                sandbox,
                (sandbox / "rules" / "13.datainSYN.xml").exists(),
                (sandbox / "compile_rule").exists(),
            )
        )
        status = "COMPLETE" if model == "stub:strong" else "PARTIAL"
        script = [
            tool_call(
                "execute",
                command="echo generated > rules/900.new.xml; printf 'RESULT PASS\\n'",
            ),
            tool_call(
                "write_file",
                file_path=str(work_dir / "report.md"),
                content=f"# Rule 900 — New: {status}\n",
            ),
            say("done"),
        ]
        return RuleAgent(
            scripted_model(script),
            checkout=sandbox,
            work_dir=work_dir,
            skills_dir=REAL_SKILLS,
        )

    report = run_evals(
        ["mmt-rule-generator", "mmt-rule-review"],
        ["stub:strong", "stub:weak"],
        checkout=repo,
        out_dir=tmp_path / "out",
        agent_factory=factory,
        skills_dir=REAL_SKILLS,
    )

    by_key = {(o.skill, o.case_id, o.model): o for o in report.outcomes}
    assert len(report.outcomes) == 38
    assert by_key[("mmt-rule-generator", "2", "stub:strong")].verdict == "pass"
    assert by_key[("mmt-rule-generator", "2", "stub:weak")].verdict == "fail"
    assert (
        by_key[("mmt-rule-generator", "2", "stub:weak")].detail
        == "PARTIAL, expected COMPLETE"
    )
    assert (
        by_key[("mmt-rule-generator", "5", "stub:strong")].detail
        == "COMPLETE, expected BLOCKED"
    )
    assert by_key[("mmt-rule-review", "1", "stub:weak")].verdict == "pass"
    assert (
        by_key[("mmt-rule-review", "3", "stub:strong")].detail
        == "COMPLETE, expected PARTIAL"
    )
    assert (
        by_key[("mmt-rule-review", "4", "stub:weak")].detail
        == "PARTIAL, expected WONT_FIX"
    )
    assert by_key[("mmt-rule-generator", "6", "stub:weak")].detail == SKIP_NEGATIVE
    # Case 9 (#97) ships its dataset docs as fixtures and accepts COMPLETE or PARTIAL; so do case 10 (#132) and case 11 (#99).
    assert by_key[("mmt-rule-generator", "9", "stub:strong")].verdict == "pass"
    assert by_key[("mmt-rule-generator", "9", "stub:weak")].verdict == "pass"
    assert by_key[("mmt-rule-generator", "10", "stub:weak")].verdict == "pass"
    assert by_key[("mmt-rule-generator", "11", "stub:strong")].verdict == "pass"
    assert by_key[("mmt-rule-generator", "11", "stub:weak")].verdict == "pass"
    assert by_key[("mmt-rule-review", "2", "stub:strong")].detail == SKIP_FIXTURE
    first = by_key[("mmt-rule-generator", "1", "stub:strong")]
    assert first.test_results == ["RESULT PASS"]
    assert first.expectations_not_graded == 8
    assert "rules/13.datainSYN.xml" in first.removed
    # 13 runnable cases per model, each in its own sandbox; the first had its ground truth removed.
    assert len(seen) == 26
    assert len({sandbox for _, sandbox, _, _ in seen}) == 26
    assert seen[0][2] is False and seen[2][2] is True
    assert all(has_binary for *_, has_binary in seen)
    # The sandboxes are gone and the real checkout is untouched.
    assert not any(sandbox.exists() for _, sandbox, _, _ in seen)
    assert (repo / "rules" / "13.datainSYN.xml").exists()
    assert not (repo / "rules" / "900.new.xml").exists()

    table = report.markdown_path.read_text(encoding="utf-8")
    assert "| Skill | Case | Kind | stub:strong | stub:weak |" in table
    assert (
        "| mmt-rule-generator | 2 B-log4shell | happy-path | pass (COMPLETE) | fail (PARTIAL, expected COMPLETE) |"
        in table
    )
    assert "| stub:strong | 10 | 3 | 6 |" in table
    assert "| stub:weak | 5 | 8 | 6 |" in table
    document = json.loads(report.json_path.read_text(encoding="utf-8"))
    assert document["models"] == ["stub:strong", "stub:weak"]
    assert len(document["outcomes"]) == 38
    assert report.failed == 11


def test_eval_needs_a_model_and_a_known_skill(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="no model to evaluate"):
        run_evals(
            ["mmt-rule-generator"],
            [],
            checkout=tmp_path,
            out_dir=tmp_path / "out",
            skills_dir=REAL_SKILLS,
        )
    with pytest.raises(UsageError, match="unknown skill: nope"):
        run_evals(
            ["nope"],
            ["stub:m"],
            checkout=tmp_path,
            out_dir=tmp_path / "out",
            skills_dir=REAL_SKILLS,
        )


def test_cli_eval_writes_the_per_model_table_for_both_default_skills(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = make_checkout(tmp_path, git=False)

    def stub(model: str, **options: object) -> object:
        # No report is written: every runnable case fails as NO_REPORT, which the table must show.
        return scripted_model([tool_call("_ping", value="ok"), say("done")])

    monkeypatch.setattr("secrulegen.agent.resolve_model", stub)

    code = main(
        [
            "eval",
            "--model",
            "stub:a",
            "--checkout",
            str(repo),
            "--out",
            str(tmp_path / "out"),
            "--skills",
            str(REAL_SKILLS),
        ]
    )

    assert code == 1
    table = (tmp_path / "out" / "results.md").read_text(encoding="utf-8")
    assert table in capsys.readouterr().out
    assert "| mmt-rule-generator | 1 " in table
    assert "| mmt-rule-review | 1 " in table
    assert "| stub:a | 0 | 13 | 6 |" in table
