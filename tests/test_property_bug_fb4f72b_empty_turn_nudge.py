"""Property test for fb4f72b (#67): an empty model turn before the report is nudged, up to a limit.

Bug: a model turn with no text and no tool call, before report.md existed, ended the run NO_REPORT.
The fix (docs/api.md, the commit message) nudges the model instead, at most MAX_EMPTY_TURNS (3) times
per run; one more empty turn ends the run NO_REPORT with a reason naming the count.
Property: for any sequence of empty turns and ordinary command turns before the report, the nudge
counts are 1..min(E, 3) for E empty turns, and the run is COMPLETE when E <= 3, NO_REPORT otherwise.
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

LIMIT = 3  # MAX_EMPTY_TURNS, documented in docs/api.md


@settings(max_examples=12, derandomize=True, deadline=None)
@given(st.lists(st.sampled_from(["empty", "command"]), max_size=6))
@example(["empty"])
@example(["empty"] * (LIMIT + 1))
def test_empty_turns_are_nudged_up_to_the_limit(turns):
    def build(work_dir):
        script = [
            AIMessage(content="")
            if t == "empty"
            else tool_call("execute", command=f"echo step {i}")
            for i, t in enumerate(turns)
        ]
        return script + [report_call(work_dir), say("done")]

    result, events = _run(build)
    empties = turns.count("empty")
    nudges = [e.data for e in events if e.type == "nudge"]
    assert [n["count"] for n in nudges] == list(range(1, min(empties, LIMIT) + 1))
    assert all(n["reason"] == "empty_turn" and n["limit"] == LIMIT for n in nudges)
    if empties <= LIMIT:
        assert result.status == "COMPLETE"
    else:
        assert result.status == "NO_REPORT"
        assert (
            result.reason
            == f"the model ended {LIMIT + 1} turns with no text and no tool call and wrote no report"
        )
