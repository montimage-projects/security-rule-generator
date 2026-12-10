"""AC5 and probes P4/P7: the agent cannot write under skills/, and keys never reach its shell or its output."""

from __future__ import annotations

import logging
import stat
import sys
from pathlib import Path

import pytest
from helpers import DEMO_SKILL, tool_results, write_skill

from secrulegen import UsageError
from secrulegen.guard import build_shell_env
from secrulegen.testing import say, tool_call

KEY = "test-key-0123456789abcdef"
STEP0_WORK_LINE = 'WORK="${XDG_CACHE_HOME:-$HOME/.cache}/mmt-rule-generator/$(date +%Y%m%d-%H%M%S)"; mkdir -p "$WORK"; echo "$WORK"'


def test_file_tools_cannot_write_under_the_skills_directory(
    make_agent, skills_dir: Path, tmp_path: Path
) -> None:
    skill_md = skills_dir / "demo-skill" / "SKILL.md"
    link = tmp_path / "link"
    link.symlink_to(skills_dir)
    extra = write_skill(
        tmp_path / "mine" / "my-skill", DEMO_SKILL.replace("demo-skill", "my-skill")
    ).resolve()
    agent = make_agent(
        [
            tool_call(
                "write_file",
                file_path=str(skills_dir / "demo-skill" / "new.txt"),
                content="x",
            ),
            tool_call(
                "edit_file",
                file_path=str(skill_md),
                old_string="# Demo",
                new_string="# Changed",
            ),
            tool_call(
                "write_file",
                file_path=str(link / "demo-skill" / "via-link.txt"),
                content="x",
            ),
            tool_call(
                "edit_file",
                file_path=str(link / "demo-skill" / "SKILL.md"),
                old_string="# Demo",
                new_string="# Changed",
            ),
            tool_call("write_file", file_path=str(extra / "new.txt"), content="x"),
            tool_call(
                "edit_file",
                file_path=str(extra / "SKILL.md"),
                old_string="# Demo",
                new_string="# Changed",
            ),
            say("done"),
        ],
        extra_skills=[extra],
    )

    agent.run("demo-skill", "an attack")

    results = tool_results(agent)
    assert len(results) == 6
    assert all("permission denied for write" in text for _, text in results)
    assert skill_md.read_text(encoding="utf-8") == DEMO_SKILL
    assert (extra / "SKILL.md").read_text(encoding="utf-8") == DEMO_SKILL.replace(
        "demo-skill", "my-skill"
    )
    assert sorted(p.name for p in (skills_dir / "demo-skill").iterdir()) == ["SKILL.md"]
    assert sorted(p.name for p in extra.iterdir()) == ["SKILL.md"]


def test_run_artifacts_are_restricted_to_the_owner(make_agent, work_dir: Path) -> None:
    agent = make_agent(
        [
            tool_call("ask_user", question="Continue?", recommended_answer="yes"),
            say("done"),
        ]
    )

    agent.run("demo-skill", "an attack")

    assert stat.S_IMODE(work_dir.stat().st_mode) & 0o777 == 0o700
    for name in (
        "secrulegen-checkpoints.sqlite",
        "secrulegen-run.json",
        "questions.md",
    ):
        assert stat.S_IMODE((work_dir / name).stat().st_mode) & 0o777 == 0o600, name


def test_file_tools_can_still_write_outside_the_skills(
    make_agent, checkout: Path
) -> None:
    agent = make_agent(
        [
            tool_call(
                "write_file",
                file_path=str(checkout / "rules" / "r.xml"),
                content="<x/>",
            ),
            say("done"),
        ]
    )

    agent.run("demo-skill", "an attack")

    assert (checkout / "rules" / "r.xml").read_text(encoding="utf-8") == "<x/>"


def test_shell_environment_carries_no_provider_key(
    make_agent, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setenv("GH_TOKEN", KEY)
    agent = make_agent([tool_call("execute", command="env"), say("done")])

    agent.run("demo-skill", "an attack")

    ((_, output),) = tool_results(agent)
    assert "PATH=" in output
    assert KEY not in output
    assert "ANTHROPIC" not in output


@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="/proc exists on Linux only"
)
def test_key_from_a_file_is_not_in_the_parent_process_environment(
    make_agent, tmp_path: Path
) -> None:
    key_file = tmp_path / "key"
    key_file.write_text(KEY, encoding="utf-8")
    agent = make_agent(
        [
            tool_call("execute", command="tr '\\0' '\\n' < /proc/$PPID/environ"),
            say("done"),
        ],
        api_key_file=key_file,
    )

    agent.run("demo-skill", "an attack")

    ((_, output),) = tool_results(agent)
    assert "PATH=" in output
    assert KEY not in output


def test_step0_work_line_resolves_under_the_run_work_dir(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent(
        [
            tool_call(
                "execute",
                command=STEP0_WORK_LINE + '; echo "HOME=$HOME"; echo "W=$WORK"',
            ),
            say("done"),
        ]
    )

    agent.run("demo-skill", "an attack")

    ((_, output),) = tool_results(agent)
    created, home, _work = output.splitlines()[:3]
    assert Path(created).is_dir()
    assert Path(created).is_relative_to(work_dir)
    assert home != "HOME="


def test_work_dir_is_exported_to_every_command(
    make_agent, work_dir: Path, checkout: Path
) -> None:
    agent = make_agent(
        [tool_call("execute", command='echo "$WORK|$MMT_SEC_REPO|$PWD"'), say("done")]
    )

    agent.run("demo-skill", "an attack")

    ((_, output),) = tool_results(agent)
    assert output.splitlines()[0] == f"{work_dir}|{checkout}|{checkout}"


def test_shell_env_passes_a_named_variable(checkout: Path, work_dir: Path) -> None:
    environ = {"PATH": "/bin", "MY_SETTING": "42", "OTHER": "no"}

    env = build_shell_env(
        checkout=checkout,
        work_dir=work_dir,
        extra_names=["MY_SETTING"],
        environ=environ,
    )

    assert env["MY_SETTING"] == "42"
    assert "OTHER" not in env


@pytest.mark.parametrize(
    "name",
    [
        "ANTHROPIC_API_KEY",
        "MY_TOKEN",
        "DB_SECRET",
        "GH_HOST",
        "GITHUB_SHA",
        "OPENAI_ORG",
        "TAVILY_API_KEY",
        "my_api_key",
    ],
)
def test_shell_env_refuses_secret_bearing_names(make_agent, name: str) -> None:
    with pytest.raises(
        UsageError, match=f"shell_env names a secret-bearing variable: {name}"
    ):
        make_agent([say("done")], shell_env=[name]).run("demo-skill", "an attack")


def test_result_events_and_logs_carry_no_key_the_agent_printed(
    make_agent,
    work_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    caplog.set_level(logging.DEBUG)
    agent = make_agent(
        [
            tool_call("execute", command=f"printf 'PASS key is {KEY}\\n'"),
            tool_call(
                "ask_user", question=f"Is {KEY} the right key?", recommended_answer=KEY
            ),
            say(f"Which key should I use, {KEY}?"),
            say("done"),
        ]
    )

    events = list(agent.stream("demo-skill", "an attack"))

    assert [event.type for event in events].count("question") == 2
    assert KEY not in repr([event.to_dict() for event in events])
    assert KEY not in agent.result.to_json()
    assert KEY not in caplog.text
    assert "[redacted]" in repr([event.to_dict() for event in events])


def test_only_secret_bearing_variables_are_redacted(
    make_agent, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = "ghp_0123456789abcdefghij"
    password = "correct-horse-battery"
    monkeypatch.setenv("GITHUB_SERVER_URL", "https://github.com")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/some-repository")
    monkeypatch.setenv("GH_HOST", "github.example.org")
    monkeypatch.setenv("GH_TOKEN", token)
    monkeypatch.setenv("DB_PASSWORD", password)
    monkeypatch.setenv("SHORT_TOKEN", "rule")
    command = f"echo https://github.com/owner/some-repository github.example.org {token} {password} rule"
    agent = make_agent([tool_call("execute", command=command), say("done")])

    shown = repr([event.to_dict() for event in agent.stream("demo-skill", "an attack")])

    assert token not in shown
    assert password not in shown
    assert (
        "echo https://github.com/owner/some-repository github.example.org [redacted] [redacted] rule"
        in shown
    )
