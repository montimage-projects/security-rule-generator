"""AC12 and AC13: the CLI uses only the public API, and the graph is importable as a subgraph."""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

import pytest
from langchain_core.messages import HumanMessage
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.graph.state import CompiledStateGraph

import secrulegen
from secrulegen import build_graph, cli
from secrulegen.cli import main
from secrulegen.testing import say, scripted_model, tool_call

COMMANDS = ["run", "resume", "list", "doctor", "preflight", "eval"]


def test_cli_imports_only_public_names_of_the_package() -> None:
    tree = ast.parse(Path(inspect.getfile(cli)).read_text(encoding="utf-8"))
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not any(
                alias.name.startswith("secrulegen") for alias in node.names
            ), "import secrulegen.<module> is private"
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "relative imports reach private modules"
            if node.module and node.module.startswith("secrulegen"):
                assert node.module == "secrulegen", f"private import from {node.module}"
                imported.extend(alias.name for alias in node.names)

    assert imported
    assert set(imported) <= set(secrulegen.__all__)
    private_access = [
        n.attr
        for n in ast.walk(tree)
        if isinstance(n, ast.Attribute)
        and isinstance(n.value, ast.Name)
        and n.value.id == "secrulegen"
    ]
    assert private_access == []


def test_public_names_are_all_importable() -> None:
    assert all(hasattr(secrulegen, name) for name in secrulegen.__all__)
    assert {
        "RuleAgent",
        "build_graph",
        "RunResult",
        "StepEvent",
        "SkillInfo",
        "DoctorCheck",
    } <= set(secrulegen.__all__)


def test_build_graph_returns_a_compiled_graph_usable_as_a_subgraph(
    skills_dir: Path, checkout: Path, work_dir: Path
) -> None:
    model = scripted_model(
        [tool_call("execute", command="echo from-the-rule-agent"), say("rule written")]
    )
    rule_agent = build_graph(
        model, checkout=checkout, work_dir=work_dir, skills_dir=skills_dir
    )
    parent = StateGraph(MessagesState)
    parent.add_node("rule_agent", rule_agent)
    parent.add_edge(START, "rule_agent")
    parent.add_edge("rule_agent", END)

    output = parent.compile().invoke(
        {"messages": [HumanMessage("Write a rule for CVE-2021-44228")]}
    )

    assert isinstance(rule_agent, CompiledStateGraph)
    assert output["messages"][-1].content == "rule written"
    assert any(
        "from-the-rule-agent" in str(m.content)
        for m in output["messages"]
        if m.type == "tool"
    )


@pytest.mark.parametrize(
    "arguments", [["--help"], *([command, "--help"] for command in COMMANDS)]
)
def test_help_exits_zero_at_every_level(
    arguments: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(arguments)

    assert exit_info.value.code == 0
    assert "usage: secrulegen" in capsys.readouterr().out


@pytest.mark.parametrize(
    "arguments",
    [
        [],
        ["bogus"],
        ["run", "demo-skill"],
        ["run", "a", "b", "--unattended", "--interactive"],
        ["resume"],
    ],
)
def test_a_usage_error_exits_64_and_writes_to_stderr_only(
    arguments: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(arguments)

    captured = capsys.readouterr()
    assert exit_info.value.code == 64
    assert captured.out == ""
    assert "error: " in captured.err
    assert "hint: run 'secrulegen" in captured.err


def test_an_unknown_skill_exits_64_with_the_available_names(
    skills_dir: Path, checkout: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(
        [
            "run",
            "nope",
            "x",
            "--unattended",
            "--model",
            "ollama:x",
            "--skills",
            str(skills_dir),
            "--checkout",
            str(checkout),
        ]
    )

    captured = capsys.readouterr()
    assert code == 64
    assert captured.out == ""
    assert (
        captured.err
        == "error: unknown skill 'nope'\nhint: available skills: demo-skill\n"
    )


def test_run_without_a_model_exits_64_and_names_the_option(
    skills_dir: Path, checkout: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(
        [
            "run",
            "demo-skill",
            "x",
            "--unattended",
            "--skills",
            str(skills_dir),
            "--checkout",
            str(checkout),
        ]
    )

    captured = capsys.readouterr()
    assert code == 64
    assert "error: no model configured" in captured.err
    assert "--model" in captured.err


def test_a_model_that_fails_preflight_exits_5(
    skills_dir: Path,
    checkout: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        "secrulegen.agent.resolve_model",
        lambda model, **options: scripted_model([say("no tools here")]),
    )

    code = main(["preflight", "--model", "stub:m"])

    captured = capsys.readouterr()
    assert code == 5
    assert "error: the model answered in text and made no tool call" in captured.err


def test_preflight_command_reports_a_model_that_calls_tools(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        "secrulegen.agent.resolve_model",
        lambda model, **options: scripted_model([tool_call("_ping", value="ok")]),
    )

    assert main(["preflight", "--model", "stub:m"]) == 0
    assert capsys.readouterr().out == "ok: the model answered a tool call\n"


@pytest.mark.parametrize("command", ["run", "preflight"])
def test_call_limit_flags_reach_the_model_options(
    command: str,
    skills_dir: Path,
    checkout: Path,
    work_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, object] = {}

    def fake_resolve(model: object, **options: object) -> object:
        seen.update(options)
        return scripted_model([tool_call("_ping", value="ok"), say("done")])

    monkeypatch.setattr("secrulegen.agent.resolve_model", fake_resolve)
    arguments = [
        "--model",
        "stub:m",
        "--max-tokens",
        "4096",
        "--request-timeout",
        "120",
    ]
    if command == "run":
        arguments = [
            "run",
            "demo-skill",
            "x",
            "--unattended",
            "--skills",
            str(skills_dir),
            "--checkout",
            str(checkout),
            "--work",
            str(work_dir),
            *arguments,
        ]
    else:
        arguments = ["preflight", *arguments]

    main(arguments)

    assert (seen["max_tokens"], seen["request_timeout"]) == (4096, 120)


def test_interactive_cli_asks_on_the_terminal_and_resumes(
    skills_dir: Path,
    checkout: Path,
    work_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    script = [
        tool_call("_ping", value="ok"),
        tool_call("ask_user", question="Approve the design?", recommended_answer="yes"),
        tool_call(
            "write_file",
            file_path=str(work_dir / "report.md"),
            content="# Rule 230 — Demo: COMPLETE\n",
        ),
        say("done"),
    ]
    monkeypatch.setattr(
        "secrulegen.agent.resolve_model",
        lambda model, **options: scripted_model(script),
    )
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO("yes\n"))

    code = main(
        [
            "run",
            "demo-skill",
            "x",
            "--interactive",
            "--model",
            "stub:m",
            "--skills",
            str(skills_dir),
            "--checkout",
            str(checkout),
            "--work",
            str(work_dir),
        ]
    )

    captured = capsys.readouterr()
    assert code == 0
    assert "Approve the design?" in captured.err
    assert "(recommended: yes)" in captured.err
    assert captured.out.startswith("status:    COMPLETE\n")


def test_interactive_cli_without_an_answer_leaves_the_run_waiting_and_resume_finishes_it(
    skills_dir: Path,
    checkout: Path,
    work_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    common = [
        "--model",
        "stub:m",
        "--skills",
        str(skills_dir),
        "--checkout",
        str(checkout),
        "--work",
        str(work_dir),
    ]
    first = [
        tool_call("_ping", value="ok"),
        tool_call("ask_user", question="Approve the design?", recommended_answer="yes"),
    ]
    monkeypatch.setattr(
        "secrulegen.agent.resolve_model", lambda model, **options: scripted_model(first)
    )
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO(""))

    assert main(["run", "demo-skill", "x", "--interactive", *common]) == 6
    assert (
        f"resume with: secrulegen resume --work {work_dir} --model stub:m --answer '<answer>'"
        in capsys.readouterr().out
    )

    second = [
        tool_call(
            "write_file",
            file_path=str(work_dir / "report.md"),
            content="# Rule 230 — Demo: BLOCKED\n",
        ),
        say("done"),
    ]
    monkeypatch.setattr(
        "secrulegen.agent.resolve_model",
        lambda model, **options: scripted_model(second),
    )

    assert main(["resume", "--answer", "no, stop", *common]) == 2
    assert "status:    BLOCKED" in capsys.readouterr().out
