"""Helpers shared by the tests."""

from __future__ import annotations

from pathlib import Path

from langchain_core.messages import AIMessage, ToolMessage

from secrulegen import RuleAgent
from secrulegen.testing import tool_call

REPO_ROOT = Path(__file__).resolve().parents[1]
REAL_SKILLS = REPO_ROOT / "skills"

DEMO_SKILL = """---
name: demo-skill
description: "Demo skill used by the tests."
metadata:
  version: 0.3.1
---

# Demo

## Step 0 — Preflight

Run `$S/prepare.sh`.

## Step 1 — Design

Read `references/design.md`. Ask for approval.

## Step 2 — Report

Write `$WORK/report.md`.
"""


def write_skill(folder: Path, text: str = DEMO_SKILL) -> Path:
    folder.mkdir(parents=True)
    (folder / "SKILL.md").write_text(text, encoding="utf-8")
    return folder


def tool_results(agent: RuleAgent) -> list[tuple[str, str]]:
    """(tool name, result text) of every tool call the main agent made, in order."""
    state = agent.build_graph().get_state(
        {"configurable": {"thread_id": agent.thread_id}}
    )
    return [
        (m.name or "", str(m.content))
        for m in state.values["messages"]
        if isinstance(m, ToolMessage)
    ]


def report_call(
    work_dir: Path, first_line: str = "# Rule 230 — Demo attack: COMPLETE"
) -> AIMessage:
    return tool_call(
        "write_file", file_path=str(work_dir / "report.md"), content=first_line + "\n"
    )
