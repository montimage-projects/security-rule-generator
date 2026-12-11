"""AC3, AC4, AC10 and probe P5: questions, approvals, and the gate on push, pull-request and issue commands."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from pathlib import Path

import anthropic
import httpx
import openai
import pytest
from helpers import report_call, tool_results
from langchain_core.messages import AIMessage, HumanMessage

from secrulegen import Question, RuleAgent, UsageError
from secrulegen.agent import (
    CUT_TURN_NUDGE,
    EMPTY_TURN_NUDGE,
    MAX_CUT_TURNS,
    MAX_EMPTY_TURNS,
)
from secrulegen.guard import (
    BLOCKED_EXIT_CODE,
    GuardedShellBackend,
    build_shell_env,
    gated_command,
)
from secrulegen.hitl import Answerer, Mode, OnQuestion
from secrulegen.testing import ScriptedModel, say, scripted_model, tool_call

DESIGN_QUESTION = "Step 3: do you approve this design (one event on http.uri)?"

GATED = [
    ("git push", "git push"),
    ("git push origin main", "git push"),
    ("git -C x push", "git push"),
    ("env X=1 git push", "git push"),
    ("sh -c 'git push'", "git push"),
    ("cd repo && git push", "git push"),
    ("gh pr create --fill", "gh pr create"),
    ("gh issue create --title t --body b", "gh issue create"),
    ("gh api repos/o/r/issues -X POST", "gh api (write)"),
    ("gh api repos/o/r/issues -f title=t", "gh api (write)"),
    ("echo issue#12 && git push", "git push"),
    ("echo $# ; gh pr create", "gh pr create"),
    ("git -C repo \\\n push origin b", "git push"),
    ("git pu\\\nsh origin b", "git push"),
    ("gh pr \\\n create", "gh pr create"),
    ("git subtree push --prefix=docs origin b", "git subtree push"),
    ("gh workflow run ci.yml", "gh workflow run"),
    ("gh label create bug", "gh label create"),
    ("gh label clone o/r", "gh label clone"),
    ("gh secret set NAME --body v", "gh secret set"),
]
NOT_GATED = [
    "git stash push",
    "git status --short",
    "git fetch origin && git pull --rebase origin main",
    "git commit -m 'explain git push'",
    "grep -r 'git push' docs",
    "gh auth status",
    "gh pr view 12",
    "gh issue list",
    "gh api repos/o/r/issues",
    "gh api -X GET repos/o/r/issues",
    "echo issue#12 && git status",
    "git subtree pull --prefix=docs origin b",
    "git log \\\n --oneline",
    "gh workflow list",
    "gh label list",
    "gh secret list",
    "gh repo clone o/r",
]


@pytest.fixture
def marker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Fake git and gh on PATH that record their arguments instead of reaching a remote."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    ran = tmp_path / "ran.txt"
    for name in ("git", "gh"):
        program = bin_dir / name
        program.write_text(
            f'#!/bin/sh\necho "{name} $*" >> "{ran}"\n', encoding="utf-8"
        )
        program.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    return ran


def backend(
    mode: Mode, checkout: Path, work_dir: Path, on_question: OnQuestion | None = None
) -> GuardedShellBackend:
    work_dir.mkdir(exist_ok=True)
    return GuardedShellBackend(
        checkout,
        answerer=Answerer(mode, work_dir, on_question),
        env=build_shell_env(checkout=checkout, work_dir=work_dir),
    )


@pytest.mark.parametrize(("command", "kind"), GATED)
def test_matcher_names_push_pr_and_issue_commands(command: str, kind: str) -> None:
    assert gated_command(command) == kind


@pytest.mark.parametrize("command", NOT_GATED)
def test_matcher_lets_read_only_commands_through(command: str) -> None:
    assert gated_command(command) is None


@pytest.mark.parametrize(("command", "kind"), GATED)
def test_unattended_backend_never_executes_a_gated_command(
    command: str, kind: str, marker: Path, checkout: Path, work_dir: Path
) -> None:
    (checkout / "repo").mkdir()
    shell = backend("unattended", checkout, work_dir)

    response = shell.execute(command)
    async_response = asyncio.run(shell.aexecute(command))

    assert response.exit_code == async_response.exit_code == BLOCKED_EXIT_CODE
    assert f"command not executed ({kind})" in response.output
    assert not marker.exists()


def test_unattended_backend_executes_an_ungated_command(
    marker: Path, checkout: Path, work_dir: Path
) -> None:
    shell = backend("unattended", checkout, work_dir)

    assert shell.execute("git stash push").exit_code == 0
    assert asyncio.run(shell.aexecute("gh auth status")).exit_code == 0
    assert marker.read_text(encoding="utf-8") == "git stash push\ngh auth status\n"


def test_interactive_backend_runs_a_gated_command_only_after_a_yes(
    marker: Path, checkout: Path, work_dir: Path
) -> None:
    asked: list[Question] = []
    answers = iter(["no", "yes"])

    def on_question(question: Question) -> str:
        asked.append(question)
        return next(answers)

    shell = backend("interactive", checkout, work_dir, on_question)

    refused = shell.execute("git push origin main")
    assert refused.exit_code == BLOCKED_EXIT_CODE
    assert not marker.exists()

    approved = shell.execute("git push origin main")
    assert approved.exit_code == 0
    assert marker.read_text(encoding="utf-8") == "git push origin main\n"
    assert [(q.kind, q.command, q.recommended_answer) for q in asked] == [
        ("approval", "git push origin main", "no")
    ] * 2


def test_unattended_run_does_not_push_from_the_main_agent_or_a_subagent(
    make_agent, marker: Path
) -> None:
    agent = make_agent(
        [
            tool_call("execute", command="git push origin main"),
            tool_call("execute", command="gh pr create --fill"),
            tool_call(
                "task", description="open the issue", subagent_type="general-purpose"
            ),
            tool_call("execute", command="gh issue create --title t --body b"),
            say("subagent done"),
            say("done"),
        ]
    )

    agent.run("demo-skill", "an attack")

    results = tool_results(agent)
    assert [name for name, _ in results] == ["execute", "execute", "task"]
    assert all("command not executed" in text for _, text in results[:2])
    assert not marker.exists()


def test_interactive_run_pauses_a_subagent_push_until_it_is_approved(
    make_agent, marker: Path
) -> None:
    agent = make_agent(
        [
            tool_call(
                "task", description="push the branch", subagent_type="general-purpose"
            ),
            tool_call("execute", command="git push origin main"),
            say("pushed"),
            say("done"),
        ],
        mode="interactive",
    )

    waiting = agent.run("demo-skill", "an attack")

    assert waiting.status == "WAITING"
    assert waiting.question is not None
    assert (waiting.question["kind"], waiting.question["command"]) == (
        "approval",
        "git push origin main",
    )
    assert not marker.exists()

    agent.resume("yes")

    assert marker.read_text(encoding="utf-8") == "git push origin main\n"


def test_interactive_run_does_not_push_when_the_answer_is_no(
    make_agent, marker: Path
) -> None:
    agent = make_agent(
        [tool_call("execute", command="git push origin main"), say("done")],
        mode="interactive",
    )

    agent.run("demo-skill", "an attack")
    agent.resume("no")

    ((_, output),) = tool_results(agent)
    assert "the user did not approve it" in output
    assert not marker.exists()


def two_calls(*calls: tuple[str, dict[str, str]]) -> AIMessage:
    """One model turn that makes several tool calls."""
    return AIMessage(
        content="",
        tool_calls=[
            {"name": name, "args": args, "id": f"multi-{i}"}
            for i, (name, args) in enumerate(calls)
        ],
    )


def test_two_questions_in_one_model_turn_are_each_answered_by_their_own_resume(
    make_agent, work_dir: Path
) -> None:
    turn = two_calls(
        ("ask_user", {"question": "Which port?", "recommended_answer": "80"}),
        ("ask_user", {"question": "Which method?", "recommended_answer": "GET"}),
    )
    agent = make_agent([turn, report_call(work_dir), say("done")], mode="interactive")
    answers = {"Which port?": "port 8080", "Which method?": "POST only"}

    result = agent.run("demo-skill", "an attack")
    asked = []
    while result.status == "WAITING":
        assert result.question is not None
        asked.append(str(result.question["question"]))
        result = agent.resume(answers[asked[-1]])

    assert sorted(asked) == ["Which method?", "Which port?"]
    assert result.status == "COMPLETE"
    assert tool_results(agent)[:2] == [
        ("ask_user", "port 8080"),
        ("ask_user", "POST only"),
    ]


@pytest.mark.parametrize("push_answer", ["yes", "no"])
def test_a_question_and_a_push_in_one_model_turn_are_answered_separately(
    make_agent, marker: Path, work_dir: Path, push_answer: str
) -> None:
    turn = two_calls(
        ("ask_user", {"question": DESIGN_QUESTION, "recommended_answer": "yes"}),
        ("execute", {"command": "git push origin main"}),
    )
    agent = make_agent([turn, report_call(work_dir), say("done")], mode="interactive")

    result = agent.run("demo-skill", "an attack")
    kinds = []
    while result.status == "WAITING":
        assert result.question is not None
        # The design approval is a yes: it must not approve the push asked in the same turn.
        assert marker.exists() == (push_answer == "yes" and "approval" in kinds)
        kinds.append(result.question["kind"])
        result = agent.resume(
            "yes" if result.question["kind"] == "question" else push_answer
        )

    assert sorted(kinds) == ["approval", "question"]
    assert result.status == "COMPLETE"
    results = dict(tool_results(agent)[:2])
    assert results["ask_user"] == "yes"
    if push_answer == "yes":
        assert marker.read_text(encoding="utf-8") == "git push origin main\n"
    else:
        assert "the user did not approve it" in results["execute"]
        assert not marker.exists()


def test_interactive_run_stops_at_the_design_approval_and_resumes_by_thread_id(
    skills_dir: Path, checkout: Path, work_dir: Path
) -> None:
    options = {
        "checkout": checkout,
        "work_dir": work_dir,
        "skills_dir": skills_dir,
        "mode": "interactive",
    }
    question = tool_call("ask_user", question=DESIGN_QUESTION, recommended_answer="yes")
    with RuleAgent(scripted_model([question]), **options) as first:
        waiting = first.run("demo-skill", "CVE-2021-44228")

    assert waiting.status == "WAITING"
    assert waiting.exit_code == 6
    assert waiting.question == {
        "kind": "question",
        "question": DESIGN_QUESTION,
        "recommended_answer": "yes",
        "command": None,
    }
    assert not (work_dir / "report.md").exists()

    # A new process: a new agent on the same work dir picks the thread up from its checkpoint.
    with RuleAgent(
        scripted_model([report_call(work_dir), say("done")]), **options
    ) as second:
        result = second.resume("yes, but only on port 8080")

        assert result.status == "COMPLETE"
        assert result.thread_id == waiting.thread_id
        assert tool_results(second)[0] == ("ask_user", "yes, but only on port 8080")


def test_resume_without_a_waiting_run_is_a_usage_error(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent([report_call(work_dir), say("done")], mode="interactive")
    agent.run("demo-skill", "an attack")

    with pytest.raises(UsageError, match="is not waiting for an answer"):
        agent.resume("yes")


def test_on_question_receives_the_design_question_and_its_answer_is_used(
    make_agent, work_dir: Path
) -> None:
    asked: list[Question] = []

    def on_question(question: Question) -> str:
        asked.append(question)
        return "approved with a 30 s window"

    agent = make_agent(
        [
            tool_call("ask_user", question=DESIGN_QUESTION, recommended_answer="yes"),
            report_call(work_dir),
            say("done"),
        ],
        on_question=on_question,
    )

    result = agent.run("demo-skill", "CVE-2021-44228")

    assert asked == [
        Question(
            text=DESIGN_QUESTION,
            recommended_answer="yes",
            kind="question",
            command=None,
        )
    ]
    assert tool_results(agent)[0] == ("ask_user", "approved with a 30 s window")
    assert (result.status, result.mode) == ("COMPLETE", "interactive")


def test_unattended_run_logs_the_question_and_uses_the_recommended_answer(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent(
        [
            tool_call(
                "ask_user",
                question=DESIGN_QUESTION,
                recommended_answer="yes, as designed",
            ),
            report_call(work_dir),
            say("done"),
        ]
    )

    result = agent.run("demo-skill", "CVE-2021-44228")

    assert tool_results(agent)[0] == ("ask_user", "yes, as designed")
    assert result.questions_path == str(work_dir / "questions.md")
    logged = (work_dir / "questions.md").read_text(encoding="utf-8")
    assert DESIGN_QUESTION in logged
    assert "Answer used: yes, as designed" in logged


def test_a_plain_text_question_is_answered_and_the_run_continues(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent(
        [say("Which port should the rule watch?"), report_call(work_dir), say("done")]
    )

    result = agent.run("demo-skill", "an attack")

    assert result.status == "COMPLETE"
    assert "Which port should the rule watch?" in (work_dir / "questions.md").read_text(
        encoding="utf-8"
    )


def test_a_final_statement_is_not_treated_as_a_question(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent([say("I could not finish."), report_call(work_dir), say("done")])

    result = agent.run("demo-skill", "an attack")

    assert result.status == "NO_REPORT"
    assert not (work_dir / "questions.md").exists()


def test_a_plain_text_question_pauses_an_interactive_run(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent(
        [say("Which port should the rule watch?"), report_call(work_dir), say("done")],
        mode="interactive",
    )

    waiting = agent.run("demo-skill", "an attack")
    assert waiting.status == "WAITING"
    assert waiting.question is not None
    assert waiting.question["question"] == "Which port should the rule watch?"

    assert agent.resume("port 8080").status == "COMPLETE"


def test_an_empty_turn_is_nudged_and_the_run_ends_with_the_report_status(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent([AIMessage(content=""), report_call(work_dir), say("done")])

    events = list(agent.stream("demo-skill", "an attack"))

    assert agent.result.status == "COMPLETE"
    nudges = [e for e in events if e.type == "nudge"]
    assert len(nudges) == 1
    assert nudges[0].data["reason"] == "empty_turn"
    assert nudges[0].data["count"] == 1
    assert nudges[0].data["limit"] == MAX_EMPTY_TURNS
    assert nudges[0].data["message"] == EMPTY_TURN_NUDGE
    messages = (
        agent.build_graph()
        .get_state({"configurable": {"thread_id": agent.thread_id}})
        .values["messages"]
    )
    sent = [m.content for m in messages if isinstance(m, HumanMessage)]
    assert EMPTY_TURN_NUDGE in sent


def test_an_empty_turn_is_nudged_in_an_interactive_run(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent(
        [AIMessage(content=""), report_call(work_dir), say("done")], mode="interactive"
    )

    events = list(agent.stream("demo-skill", "an attack"))

    assert agent.result.status == "COMPLETE"
    assert [e.data["count"] for e in events if e.type == "nudge"] == [1]


def test_empty_turns_up_to_the_limit_end_no_report_with_that_reason(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent(
        [AIMessage(content="") for _ in range(MAX_EMPTY_TURNS + 1)]
        + [report_call(work_dir), say("done")]
    )

    events = list(agent.stream("demo-skill", "an attack"))

    result = agent.result
    assert result.status == "NO_REPORT"
    assert (
        result.reason
        == f"the model ended {MAX_EMPTY_TURNS + 1} turns with no text and no tool call and wrote no report"
    )
    assert [e.data["count"] for e in events if e.type == "nudge"] == list(
        range(1, MAX_EMPTY_TURNS + 1)
    )
    assert not (work_dir / "report.md").exists()


def test_an_empty_turn_after_the_report_ends_the_run_without_a_nudge(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent([report_call(work_dir), AIMessage(content="")])

    events = list(agent.stream("demo-skill", "an attack"))

    assert agent.result.status == "COMPLETE"
    assert not [e for e in events if e.type == "nudge"]


def test_the_empty_turn_limit_counts_across_resume(make_agent, work_dir: Path) -> None:
    script = [AIMessage(content=""), say("Which port should the rule watch?")]
    script += [AIMessage(content="") for _ in range(MAX_EMPTY_TURNS)] + [
        report_call(work_dir),
        say("done"),
    ]
    agent = make_agent(script, mode="interactive")

    assert agent.run("demo-skill", "an attack").status == "WAITING"
    events = list(agent.stream_resume("port 8080"))

    assert agent.result.status == "NO_REPORT"
    assert [e.data["count"] for e in events if e.type == "nudge"] == list(
        range(2, MAX_EMPTY_TURNS + 1)
    )


def cut_reply(text: str = "Thinking about the design of the rule") -> AIMessage:
    return AIMessage(content=text, response_metadata={"finish_reason": "length"})


def test_a_turn_cut_at_max_tokens_is_reported_and_the_model_is_asked_to_continue(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent([cut_reply(), report_call(work_dir), say("done")])

    events = list(agent.stream("demo-skill", "an attack"))

    assert agent.result.status == "COMPLETE"
    limits = [e.data for e in events if e.type == "model_limit"]
    assert limits == [
        {"reason": "max_tokens", "max_tokens": None, "finish_reason": "length"}
    ]
    nudges = [e.data for e in events if e.type == "nudge"]
    assert nudges == [
        {
            "reason": "max_tokens",
            "message": CUT_TURN_NUDGE,
            "count": 1,
            "limit": MAX_CUT_TURNS,
        }
    ]
    messages = (
        agent.build_graph()
        .get_state({"configurable": {"thread_id": agent.thread_id}})
        .values["messages"]
    )
    assert CUT_TURN_NUDGE in [
        m.content for m in messages if isinstance(m, HumanMessage)
    ]


def test_a_complete_turn_that_ends_on_text_is_not_nudged(make_agent) -> None:
    agent = make_agent(
        [AIMessage(content="I am done.", response_metadata={"finish_reason": "stop"})]
    )

    events = list(agent.stream("demo-skill", "an attack"))

    assert agent.result.status == "NO_REPORT"
    assert not [e for e in events if e.type in {"nudge", "model_limit"}]


def test_turns_cut_at_max_tokens_up_to_the_limit_end_no_report_with_that_reason(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent(
        [cut_reply() for _ in range(MAX_CUT_TURNS + 1)]
        + [report_call(work_dir), say("done")]
    )

    events = list(agent.stream("demo-skill", "an attack"))

    result = agent.result
    assert result.status == "NO_REPORT"
    assert (
        result.reason
        == f"the model reached the output token limit (max_tokens) in {MAX_CUT_TURNS + 1} turns and wrote no report"
    )
    assert [e.data["count"] for e in events if e.type == "nudge"] == list(
        range(1, MAX_CUT_TURNS + 1)
    )
    assert len([e for e in events if e.type == "model_limit"]) == MAX_CUT_TURNS + 1


def test_a_cut_turn_after_the_report_ends_the_run_without_a_nudge(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent([report_call(work_dir), cut_reply("Summary of the ru")])

    events = list(agent.stream("demo-skill", "an attack"))

    assert agent.result.status == "COMPLETE"
    assert [e.type for e in events if e.type in {"nudge", "model_limit"}] == [
        "model_limit"
    ]


def test_a_tool_call_cut_at_max_tokens_is_reported_once_and_the_run_continues(
    make_agent, work_dir: Path
) -> None:
    # The cut reply carries an invalid tool call. After the nudge, deepagents patches the dangling
    # call by re-sending the whole history; the old cut reply must not count as a new cut.
    def cut_call(call_id: str) -> AIMessage:
        return AIMessage(
            content="",
            invalid_tool_calls=[
                {
                    "name": "write_file",
                    "args": '{"file_path": "/tmp/x',
                    "id": call_id,
                    "error": None,
                    "type": "invalid_tool_call",
                }
            ],
            response_metadata={"finish_reason": "length"},
        )

    agent = make_agent(
        [
            cut_call("call_cut_1"),
            cut_call("call_cut_2"),
            report_call(work_dir),
            say("done"),
        ]
    )

    events = list(agent.stream("demo-skill", "an attack"))

    assert agent.result.status == "COMPLETE"
    limited = [e.type for e in events if e.type in {"nudge", "model_limit"}]
    assert limited == ["model_limit", "nudge", "model_limit", "nudge"]
    assert [e.data["count"] for e in events if e.type == "nudge"] == [1, 2]


def test_the_history_replayed_after_a_cut_tool_call_does_not_repeat_earlier_events(
    make_agent, work_dir: Path
) -> None:
    # deepagents re-sends the whole history to patch the cut call: the command run before the cut
    # and its PASS line must be reported once, not again after each nudge.
    cut = AIMessage(
        content="",
        invalid_tool_calls=[
            {
                "name": "write_file",
                "args": '{"file_path": "/tmp/x',
                "id": "call_cut",
                "error": None,
                "type": "invalid_tool_call",
            }
        ],
        response_metadata={"finish_reason": "length"},
    )
    agent = make_agent(
        [
            tool_call("execute", command="echo PASS one"),
            cut,
            report_call(work_dir),
            say("done"),
        ]
    )

    events = list(agent.stream("demo-skill", "an attack"))

    assert agent.result.status == "COMPLETE"
    assert [e.data["command"] for e in events if e.type == "command"] == [
        "echo PASS one"
    ]
    assert [e.data["check"] for e in events if e.type == "test_result"] == ["one"]
    assert [e.type for e in events if e.type in {"nudge", "model_limit"}] == [
        "model_limit",
        "nudge",
    ]


_CUT_CALL = [
    {
        "name": "write_file",
        "args": '{"file_path": "/tmp/x',
        "id": "call_cut",
        "error": None,
        "type": "invalid_tool_call",
    }
]


def _cut_with_a_valid_call() -> AIMessage:
    # A cut reply that still carries one complete tool call: the agent runs it and calls the model
    # again, and the next reply arrives together with the history re-sent to patch the cut call.
    call = tool_call("execute", command="echo PASS one")
    return AIMessage(
        content="",
        tool_calls=call.tool_calls,
        invalid_tool_calls=_CUT_CALL,
        response_metadata={"finish_reason": "length"},
    )


def test_a_new_reply_sent_with_the_replayed_history_is_reported(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent(
        [
            _cut_with_a_valid_call(),
            tool_call("execute", command="echo PASS two"),
            report_call(work_dir),
            say("done"),
        ]
    )

    events = list(agent.stream("demo-skill", "an attack"))

    assert agent.result.status == "COMPLETE"
    assert [e.data["command"] for e in events if e.type == "command"] == [
        "echo PASS one",
        "echo PASS two",
    ]
    assert [e.data["check"] for e in events if e.type == "test_result"] == [
        "one",
        "two",
    ]
    assert [e.type for e in events if e.type in {"nudge", "model_limit"}] == [
        "model_limit"
    ]


def test_a_question_sent_with_the_replayed_history_is_asked_not_nudged(
    make_agent, work_dir: Path
) -> None:
    agent = make_agent(
        [
            _cut_with_a_valid_call(),
            say("Which port should the rule watch?"),
            report_call(work_dir),
            say("done"),
        ]
    )

    events = list(agent.stream("demo-skill", "an attack"))

    assert agent.result.status == "COMPLETE"
    assert [
        e.type for e in events if e.type in {"question", "nudge", "model_limit"}
    ] == ["model_limit", "question"]
    assert [e.data["question"] for e in events if e.type == "question"] == [
        "Which port should the rule watch?"
    ]


_REQUEST = httpx.Request("POST", "http://vllm:8000/v1/chat/completions")


def _failing(error: Exception) -> Iterator[AIMessage]:
    raise error
    yield AIMessage(
        content=""
    )  # makes this a generator: the error is raised at the first model call


@pytest.mark.parametrize(
    "error",
    [
        openai.APITimeoutError(request=_REQUEST),
        anthropic.APITimeoutError(request=_REQUEST),
        httpx.ReadTimeout("timed out", request=_REQUEST),
    ],
    ids=["openai", "anthropic", "httpx"],
)
def test_a_model_call_that_times_out_ends_error_with_a_reason_naming_the_timeout(
    error: Exception, skills_dir: Path, checkout: Path, work_dir: Path
) -> None:
    with RuleAgent(
        ScriptedModel(messages=_failing(error)),
        checkout=checkout,
        work_dir=work_dir,
        skills_dir=skills_dir,
    ) as agent:
        events = list(agent.stream("demo-skill", "an attack"))

    result = agent.result
    assert (result.status, result.exit_code) == ("ERROR", 5)
    assert result.reason == (
        "each attempt of the model call timed out (request_timeout) and the client's retries were used up: "
        f"{type(error).__name__}: {error}"
    )
    assert [e.data for e in events if e.type == "model_limit"] == [
        {"reason": "timeout", "request_timeout": None}
    ]
    assert events[-1].type == "run_finished"


def test_a_model_call_that_fails_otherwise_ends_error_without_a_timeout_event(
    skills_dir: Path, checkout: Path, work_dir: Path
) -> None:
    error = openai.APIConnectionError(request=_REQUEST)
    with RuleAgent(
        ScriptedModel(messages=_failing(error)),
        checkout=checkout,
        work_dir=work_dir,
        skills_dir=skills_dir,
    ) as agent:
        events = list(agent.stream("demo-skill", "an attack"))

    assert agent.result.reason == "APIConnectionError: Connection error."
    assert not [e for e in events if e.type == "model_limit"]


def test_the_run_started_event_carries_the_model_limits(
    make_agent, work_dir: Path
) -> None:
    events = list(
        make_agent([report_call(work_dir), say("done")]).stream(
            "demo-skill", "an attack"
        )
    )

    assert events[0].type == "run_started"
    assert events[0].data["model_limits"] == {
        "max_tokens": None,
        "request_timeout": None,
    }


def test_on_question_with_unattended_mode_is_rejected(
    skills_dir: Path, checkout: Path
) -> None:
    with pytest.raises(
        UsageError, match="on_question is set but the mode is unattended"
    ):
        RuleAgent(
            skills_dir=skills_dir,
            checkout=checkout,
            mode="unattended",
            on_question=lambda question: "yes",
        )


def test_unknown_mode_is_rejected(skills_dir: Path, checkout: Path) -> None:
    with pytest.raises(
        UsageError, match="mode 'batch' is not one of: unattended, interactive"
    ):
        RuleAgent(skills_dir=skills_dir, checkout=checkout, mode="batch")
