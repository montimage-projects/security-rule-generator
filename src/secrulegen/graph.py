"""Agent wiring: the compiled LangGraph graph built with deepagents."""

from __future__ import annotations

import os
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from deepagents import FilesystemPermission, create_deep_agent
from deepagents.backends import CompositeBackend, FilesystemBackend
from langchain_core.language_models import BaseChatModel
from langchain_core.tools import BaseTool
from langgraph.graph.state import CompiledStateGraph
from langgraph.types import Checkpointer

from .errors import UsageError
from .guard import DEFAULT_SHELL_TIMEOUT, GuardedShellBackend, build_shell_env
from .hitl import Answerer, Mode, OnQuestion, make_ask_user_tool
from .models import resolve_model
from .skills import resolve_skills_dir, skill_sources
from .webtools import web_tools

MODES: tuple[Mode, ...] = ("unattended", "interactive")

SYSTEM_PROMPT = """You run one rule-engineering skill as a headless service, with no chat user.

Rules of this service:
- The skill's SKILL.md is the procedure. Read it first, then follow its steps in order and read each reference file only at its step.
- Ask every question and request every approval with the ask_user tool, giving your recommended answer. Never ask in plain text and never end your turn on a question.
- The work directory already exists and is exported as $WORK in every shell command. Use it; do not create another one.
- The skills directories are read-only. Do not write or edit anything in them; the skill's Self-Improve section does not apply.
- Never push, open a pull request or file an issue unless the user approved that exact command through ask_user. In an unattended run, never.
- When the skill defines a Step Completion Report, print that block after each step.
- End the run by writing the skill's report file, with its status on the first line.
"""


def _resolve_dir(label: str, value: str | os.PathLike[str]) -> Path:
    path = Path(os.path.realpath(Path(value).expanduser()))
    if not path.is_dir():
        raise UsageError(
            f"{label} {path} is not a directory",
            hint=f"pass an existing directory as {label}",
        )
    return path


def build_graph(
    model: str | BaseChatModel | None = None,
    *,
    checkout: str | os.PathLike[str],
    work_dir: str | os.PathLike[str],
    mode: Mode = "unattended",
    skills_dir: str | os.PathLike[str] | None = None,
    extra_skills: Iterable[str | os.PathLike[str]] = (),
    tools: Sequence[BaseTool | Any] = (),
    on_question: OnQuestion | None = None,
    checkpointer: Checkpointer = None,
    shell_env: Iterable[str] = (),
    shell_timeout: int = DEFAULT_SHELL_TIMEOUT,
) -> CompiledStateGraph:
    """Return the compiled graph: a deep agent over the skills, a guarded shell and the question tool.

    The graph takes `{"messages": [...]}` and can be invoked directly or added to another
    LangGraph graph as a node. Shell commands run in `checkout`. Skill folders are routed to
    read-only filesystem backends under their real absolute paths, and file-tool writes there
    are denied.
    """
    if mode not in MODES:
        raise UsageError(f"mode '{mode}' is not one of: {', '.join(MODES)}")
    if mode == "unattended" and on_question is not None:
        raise UsageError(
            "on_question is set but the mode is unattended",
            hint="use mode='interactive' with on_question, or drop on_question",
        )
    checkout_dir = _resolve_dir("checkout", checkout)
    work = Path(os.path.realpath(Path(work_dir).expanduser()))
    work.mkdir(parents=True, exist_ok=True)
    sources = skill_sources(resolve_skills_dir(skills_dir), extra_skills)
    answerer = Answerer(mode, work, on_question)
    shell = GuardedShellBackend(
        checkout_dir,
        answerer=answerer,
        env=build_shell_env(
            checkout=checkout_dir, work_dir=work, extra_names=shell_env
        ),
        timeout=shell_timeout,
    )
    prefixes = [f"{source}/" for source in sources]
    backend = CompositeBackend(
        default=shell,
        routes={
            prefix: FilesystemBackend(root_dir=prefix, virtual_mode=True)
            for prefix in prefixes
        },
    )
    return create_deep_agent(
        model=resolve_model(model),
        tools=[make_ask_user_tool(answerer), *web_tools(), *tools],
        system_prompt=SYSTEM_PROMPT,
        skills=prefixes,
        permissions=[
            FilesystemPermission(
                operations=["write"],
                paths=[f"{prefix}**" for prefix in prefixes],
                mode="deny",
            )
        ],
        backend=backend,
        checkpointer=checkpointer,
        name="secrulegen",
    )
