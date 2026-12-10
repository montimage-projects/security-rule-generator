"""Property test for 69ca21b (#68): turns cut at max_tokens are nudged, and replayed history is reported once.

Bugs fixed (commit message, docs/api.md): a reply cut at the output limit ended the run NO_REPORT, and
after a cut tool call deepagents re-sends the whole history, whose old messages were fed to the event
parser again, repeating command events. The fix nudges a cut turn at most MAX_CUT_TURNS (3) times
(one more cut turn ends the run NO_REPORT with a reason naming the count) and handles each message once.
Property: for any sequence of cut text replies, cut tool calls and commands before the report, each
command is reported exactly once, in order, and the cut turns are nudged 1..min(C, 3).
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from helpers import report_call, write_skill
from langchain_core.messages import AIMessage

from secrulegen import RuleAgent
from secrulegen.testing import say, scripted_model, tool_call


def _run(build_script):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        write_skill(root / "skills" / "demo-skill")
        (root / "checkout").mkdir()
        work_dir = root / "work"
        script = build_script(work_dir)
        agent = RuleAgent(
            scripted_model(script),
            checkout=root / "checkout",
            work_dir=work_dir,
            skills_dir=root / "skills",
        )
        try:
            events = list(agent.stream("demo-skill", "an attack"))
            return agent.result, events
        finally:
            agent.close()


from hypothesis import example, given, settings
from hypothesis import strategies as st

LIMIT = 3  # MAX_CUT_TURNS, documented in docs/api.md


def _cut_text():
    return AIMessage(
        content="Thinking about the design of the rule",
        response_metadata={"finish_reason": "length"},
    )


def _cut_call(call_id):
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


@settings(max_examples=12, derandomize=True, deadline=None)
@given(st.lists(st.sampled_from(["cut_text", "cut_call", "command"]), max_size=6))
@example(["cut_text"])
@example(["command", "cut_call"])
@example(["cut_text"] * (LIMIT + 1))
def test_cut_turns_are_nudged_and_history_is_reported_once(turns):
    def build(work_dir):
        script = []
        for i, t in enumerate(turns):
            if t == "cut_text":
                script.append(_cut_text())
            elif t == "cut_call":
                script.append(_cut_call(f"call_cut_{i}"))
            else:
                script.append(tool_call("execute", command=f"echo PASS c{i}"))
        return script + [report_call(work_dir), say("done")]

    result, events = _run(build)
    executed, cuts = [], 0
    for i, t in enumerate(turns):
        if t == "command":
            executed.append(f"echo PASS c{i}")
        else:
            cuts += 1
            if cuts > LIMIT:
                break
    assert [e.data["command"] for e in events if e.type == "command"] == executed
    assert [e.data["count"] for e in events if e.type == "nudge"] == list(
        range(1, min(cuts, LIMIT) + 1)
    )
    if cuts <= LIMIT:
        assert result.status == "COMPLETE"
    else:
        assert result.status == "NO_REPORT"
        assert (
            result.reason
            == f"the model reached the output token limit (max_tokens) in {LIMIT + 1} turns and wrote no report"
        )
