"""AC1 and AC11: skills are discovered from folders, with no code change for a new one."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml
from helpers import DEMO_SKILL, REAL_SKILLS, report_call, write_skill

from secrulegen import RuleAgent, UsageError
from secrulegen.cli import main
from secrulegen.skills import SKILLS_DIR_ENV, parse_steps, resolve_skills_dir
from secrulegen.testing import say, tool_call

SIX_SKILLS = [
    "mmt-rule-generator",
    "mmt-rule-review",
    "snort-rule-generator",
    "snort-to-mmt-rule",
    "suricata-rule-generator",
    "suricata-to-mmt-rule",
]


def frontmatter_version(skill: str) -> str:
    text = (REAL_SKILLS / skill / "SKILL.md").read_text(encoding="utf-8")
    return str(yaml.safe_load(text.split("---", 2)[1])["metadata"]["version"])


def test_lists_the_six_skills_with_their_frontmatter_versions() -> None:
    skills = RuleAgent(skills_dir=REAL_SKILLS).list_skills()

    assert [skill.name for skill in skills] == SIX_SKILLS
    assert {skill.name: skill.version for skill in skills} == {
        name: frontmatter_version(name) for name in SIX_SKILLS
    }
    assert all(skill.description for skill in skills)


def test_cli_list_prints_the_six_skills(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["list", "--json", "--skills", str(REAL_SKILLS)]) == 0

    listed = json.loads(capsys.readouterr().out)
    assert [entry["name"] for entry in listed] == SIX_SKILLS
    assert set(listed[0]) == {"name", "version", "description", "path"}


def test_a_new_skill_folder_is_listed_without_a_code_change(tmp_path: Path) -> None:
    copy = tmp_path / "skills"
    shutil.copytree(REAL_SKILLS, copy)
    write_skill(copy / "demo-skill")

    names = [skill.name for skill in RuleAgent(skills_dir=copy).list_skills()]

    assert names == sorted([*SIX_SKILLS, "demo-skill"])


def test_extra_skill_folder_is_listed_and_runnable(
    make_agent, tmp_path: Path, work_dir: Path
) -> None:
    extra = write_skill(
        tmp_path / "mine" / "my-skill", DEMO_SKILL.replace("demo-skill", "my-skill")
    )
    agent = make_agent(
        [
            tool_call("read_file", file_path=str(extra.resolve() / "SKILL.md")),
            report_call(work_dir),
            say("done"),
        ],
        extra_skills=[extra],
    )

    assert [skill.name for skill in agent.list_skills()] == ["demo-skill", "my-skill"]
    result = agent.run("my-skill", "an attack")

    assert (result.status, result.skill) == ("COMPLETE", "my-skill")


def test_extra_skills_accepts_a_directory_of_skill_folders(
    skills_dir: Path, tmp_path: Path
) -> None:
    write_skill(
        tmp_path / "more" / "other-skill",
        DEMO_SKILL.replace("demo-skill", "other-skill"),
    )

    agent = RuleAgent(skills_dir=skills_dir, extra_skills=[tmp_path / "more"])

    assert [skill.name for skill in agent.list_skills()] == [
        "demo-skill",
        "other-skill",
    ]


def test_extra_skills_folder_without_a_skill_is_a_usage_error(
    skills_dir: Path, tmp_path: Path
) -> None:
    (tmp_path / "empty").mkdir()

    with pytest.raises(UsageError, match="holds no SKILL.md"):
        RuleAgent(
            skills_dir=skills_dir, extra_skills=[tmp_path / "empty"]
        ).list_skills()


def test_skill_whose_name_differs_from_its_folder_is_rejected(tmp_path: Path) -> None:
    write_skill(tmp_path / "skills" / "renamed")

    with pytest.raises(
        UsageError, match="declares name 'demo-skill' but its folder is 'renamed'"
    ):
        RuleAgent(skills_dir=tmp_path / "skills").list_skills()


def test_description_with_quotes_markup_and_non_ascii_is_returned_unchanged(
    tmp_path: Path,
) -> None:
    description = 'Détecte <script> & "quotes" — 攻撃'
    text = DEMO_SKILL.replace(
        '"Demo skill used by the tests."', json.dumps(description, ensure_ascii=False)
    )
    write_skill(tmp_path / "skills" / "demo-skill", text)

    (skill,) = RuleAgent(skills_dir=tmp_path / "skills").list_skills()

    assert skill.description == description
    assert skill.version == "0.3.1"


def test_explicit_skills_dir_wins_over_the_environment(
    skills_dir: Path, tmp_path: Path
) -> None:
    other = tmp_path / "other"
    write_skill(other / "env-skill", DEMO_SKILL.replace("demo-skill", "env-skill"))
    env = {SKILLS_DIR_ENV: str(other)}

    assert resolve_skills_dir(skills_dir, env=env) == skills_dir
    assert resolve_skills_dir(None, env=env) == other.resolve()


def test_skills_dir_without_skills_is_a_usage_error_with_a_hint(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="holds no skill folder") as error:
        resolve_skills_dir(tmp_path)

    assert "SKILL.md" in (error.value.hint or "")


def test_unknown_skill_names_the_available_ones(make_agent) -> None:
    with pytest.raises(UsageError, match="unknown skill 'nope'") as error:
        make_agent([]).run("nope", "x")

    assert "demo-skill" in (error.value.hint or "")


def test_empty_input_is_a_usage_error(make_agent) -> None:
    with pytest.raises(UsageError, match="the input is empty"):
        make_agent([]).run("demo-skill", "  ")


def test_steps_of_the_rule_generator_are_read_from_its_headings() -> None:
    steps = parse_steps(
        (REAL_SKILLS / "mmt-rule-generator" / "SKILL.md").read_text(encoding="utf-8")
    )

    assert [step.number for step in steps] == list(range(10))
    assert steps[3].name == "Explain and design"
    assert "test_rule.sh" in steps[6].scripts
    assert "final-report.md" in steps[8].references
