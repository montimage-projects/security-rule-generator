"""RuleAgent: the public entry point. The CLI is a thin layer over this class."""

from __future__ import annotations

import asyncio
import fnmatch
import json
import os
import sqlite3
import time
import uuid
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path
from typing import Any, Self, TypedDict

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, RemoveMessage
from langchain_core.tools import BaseTool
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph.state import CompiledStateGraph
from langgraph.types import Command

from . import verify
from .doctor import DoctorCheck, run_doctor
from .errors import UsageError
from .events import EventParser, Redactor, StepEvent, message_text
from .graph import MODES, build_graph
from .guard import DEFAULT_SHELL_TIMEOUT
from .hitl import QUESTIONS_FILE, Mode, OnQuestion, Question, record_question
from .models import (
    API_KEY_FILE_ENV,
    MODEL_ENV,
    model_label,
    model_limits,
    output_limit_cut,
    preflight_model,
    resolve_model,
)
from .result import SKILL_STATUSES, RunResult, find_report, parse_report
from .skills import SkillInfo, discover_skills, resolve_skills_dir, skill_sources

CHECKOUT_ENV = "SECRULEGEN_CHECKOUT"
WORK_ENV = "SECRULEGEN_WORK"
STATE_FILE = "secrulegen-run.json"
CHECKPOINT_FILE = "secrulegen-checkpoints.sqlite"

MAX_TEXT_QUESTIONS = 5
"""How many times a run may end its turn on a plain-text question before it is stopped."""

MAX_EMPTY_TURNS = 3
"""How many times a run is asked to continue after a model turn with no text and no tool call."""

EMPTY_TURN_NUDGE = (
    "Your last turn ended with no text and no tool call, and the run has no report.md yet. "
    "Continue the skill from where you stopped, and write report.md when the run is done."
)

MAX_CUT_TURNS = 3
"""How many times a run is asked to continue after a model turn cut at the output-token limit."""

CUT_TURN_NUDGE = (
    "Your last turn was cut at the output token limit (max_tokens), and the run has no report.md yet. "
    "Continue from where you stopped. Keep your reasoning shorter, and write long files with tools "
    "in several smaller steps."
)

_TIMEOUT_ERRORS = {
    ("openai", "APITimeoutError"),
    ("anthropic", "APITimeoutError"),
    ("httpx", "TimeoutException"),
}
"""Exceptions a provider client raises when a model call ran past its timeout, by package and class."""


def _is_timeout(error: BaseException) -> bool:
    return any(
        (cls.__module__.split(".")[0], cls.__name__) in _TIMEOUT_ERRORS
        for cls in type(error).__mro__
    )


SECRET_ENV_PATTERNS = ("*_API_KEY", "*_TOKEN", "*_SECRET", "*_PASSWORD")
"""Names whose values are redacted from events, questions and results.

Narrower than the shell deny list: `GITHUB_SERVER_URL` or `GH_HOST` stay out of the agent shell
but hold no secret, and redacting their values would blank ordinary text.
"""

MIN_SECRET_LENGTH = 8
"""A shorter value is not redacted: it would match ordinary words."""


def _make_private(path: Path, *, directory: bool = False) -> None:
    """Restrict a run artifact to its owner where the platform supports POSIX modes."""
    try:
        path.chmod(0o700 if directory else 0o600)
    except OSError:
        pass


_UNATTENDED_REPLY = (
    "No user is available in this unattended run. Use your recommended answer, record the "
    "question with the ask_user tool, and continue the skill to its final report."
)


def is_secret_env_name(name: str) -> bool:
    """True when the variable `name` holds a secret by its name (case-insensitive)."""
    return any(
        fnmatch.fnmatchcase(name.upper(), pattern) for pattern in SECRET_ENV_PATTERNS
    )


def _default_work_dir(skill_hint: str = "run") -> Path:
    cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return (
        cache
        / "secrulegen"
        / f"{skill_hint}-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    )


def run_prompt(
    skill: SkillInfo, input_text: str, *, mode: Mode, checkout: Path, work_dir: Path
) -> str:
    """The first user message: it starts the skill by name, as the `/<skill>` slash command does."""
    if mode == "unattended":
        mode_line = (
            "unattended: no user can answer. Send each question to ask_user with your recommended answer; "
            f"it is recorded in {work_dir / QUESTIONS_FILE} and the recommended answer is returned. "
            "Never push, open a pull request or file an issue."
        )
    else:
        mode_line = (
            "interactive: a user answers through ask_user. Ask for the approvals the skill requires "
            "(design approval, and explicit confirmation before any push, pull request or issue)."
        )
    return (
        f"Run the skill `{skill.name}` now. This message replaces the slash command `/{skill.name} {input_text}`.\n\n"
        f"- Skill file: {skill.path}/SKILL.md (read it first)\n"
        f"- $S (the skill's scripts): {skill.path}/scripts\n"
        f"- Input: {input_text}\n"
        f"- Run mode: {mode_line}\n"
        f"- mmt-security checkout (the working directory of every command, and $MMT_SEC_REPO): {checkout}\n"
        f"- $WORK (already created, exported in every command): {work_dir}\n\n"
        "Follow the skill's steps in order, print its Step Completion Report after each step when the skill "
        "defines one, and finish by writing the report file the skill defines."
    )


class _ModelOptions(TypedDict):
    """The keyword options RuleAgent passes to resolve_model."""

    base_url: str | None
    api_key_file: str | os.PathLike[str] | None
    num_ctx: int | None
    context_window: int | None
    max_tokens: int | None
    request_timeout: int | None


class RuleAgent:
    """Runs a skill headless.

    Args:
        model: a `provider:model` string, a LangChain chat model object, or None to use
            `$SECRULEGEN_MODEL`. It is resolved at the first run, so `list_skills()` and
            `doctor()` need no model.
        checkout: the mmt-security checkout (default `$SECRULEGEN_CHECKOUT`, then the current directory).
        work_dir: the run's work dir, exported to the agent shell as `$WORK` (default
            `$SECRULEGEN_WORK`, then a new directory under the user cache). Use one work dir per run.
        mode: `unattended` or `interactive`. Default: `interactive` when `on_question` is
            given, else `unattended`.
        skills_dir: the skills directory (default: see `resolve_skills_dir`).
        extra_skills: more skill folders, or directories of skill folders.
        tools: extra LangChain tools for the agent.
        on_question: a callback that receives each `Question` (skill gates and command
            approvals) and returns the answer. Without it, an interactive run pauses with status
            `WAITING` at each question and continues with `resume()`.
        thread_id: the LangGraph thread to run or resume (default: a new one).
        base_url, api_key_file, num_ctx, context_window, max_tokens, request_timeout: model
            options, see `resolve_model`.
        shell_env: names of extra environment variables to pass to the agent shell.
        shell_timeout: seconds one shell command may run.
        check_model: run a one-turn tool-call check before the first run. Default: only when
            `model` is a string; a model object is the caller's to check.
    """

    def __init__(
        self,
        model: str | BaseChatModel | None = None,
        *,
        checkout: str | os.PathLike[str] | None = None,
        work_dir: str | os.PathLike[str] | None = None,
        mode: Mode | None = None,
        skills_dir: str | os.PathLike[str] | None = None,
        extra_skills: Iterable[str | os.PathLike[str]] = (),
        tools: Sequence[BaseTool | Any] = (),
        on_question: OnQuestion | None = None,
        thread_id: str | None = None,
        base_url: str | None = None,
        api_key_file: str | os.PathLike[str] | None = None,
        num_ctx: int | None = None,
        context_window: int | None = None,
        max_tokens: int | None = None,
        request_timeout: int | None = None,
        shell_env: Iterable[str] = (),
        shell_timeout: int = DEFAULT_SHELL_TIMEOUT,
        check_model: bool | None = None,
    ) -> None:
        self.mode: Mode = mode or (
            "interactive" if on_question is not None else "unattended"
        )
        if self.mode not in MODES:
            raise UsageError(f"mode '{self.mode}' is not one of: {', '.join(MODES)}")
        if self.mode == "unattended" and on_question is not None:
            raise UsageError(
                "on_question is set but the mode is unattended",
                hint="use mode='interactive' with on_question, or drop on_question",
            )
        self.checkout = Path(
            os.path.realpath(
                Path(
                    checkout or os.environ.get(CHECKOUT_ENV) or Path.cwd()
                ).expanduser()
            )
        )
        chosen_work = work_dir or os.environ.get(WORK_ENV)
        self.work_dir = (
            Path(os.path.realpath(Path(chosen_work).expanduser()))
            if chosen_work
            else _default_work_dir()
        )
        self.thread_id = thread_id or uuid.uuid4().hex
        self._model = model
        self._model_options: _ModelOptions = {
            "base_url": base_url,
            "api_key_file": api_key_file,
            "num_ctx": num_ctx,
            "context_window": context_window,
            "max_tokens": max_tokens,
            "request_timeout": request_timeout,
        }
        self._check_model = (
            isinstance(model, str) or model is None
            if check_model is None
            else check_model
        )
        self._skills_dir = skills_dir
        self._extra_skills = tuple(extra_skills)
        self._tools = tuple(tools)
        self._on_question = on_question
        self._shell_env = tuple(shell_env)
        self._shell_timeout = shell_timeout
        self._chat: BaseChatModel | None = None
        self._graph: CompiledStateGraph | None = None
        self._connection: sqlite3.Connection | None = None
        self._result: RunResult | None = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """Close the checkpoint database."""
        if self._connection is not None:
            self._connection.close()
            self._connection = None
            self._graph = None

    # --- no model needed -------------------------------------------------

    def list_skills(self) -> list[SkillInfo]:
        """The skills found, each with name, version and description."""
        return discover_skills(
            skill_sources(resolve_skills_dir(self._skills_dir), self._extra_skills)
        )

    def doctor(self) -> list[DoctorCheck]:
        """The environment checks, as `secrulegen doctor` reports them."""
        return run_doctor(
            checkout=self.checkout, work_dir=self.work_dir, skills_dir=self._skills_dir
        )

    # --- model and graph -------------------------------------------------

    def _chat_model(self) -> BaseChatModel:
        if self._chat is None:
            self._chat = resolve_model(self._model, **self._model_options)
        return self._chat

    def preflight(self) -> None:
        """Check that the model answers one tool-call turn. Raises `ModelPreflightError` otherwise."""
        preflight_model(self._chat_model())

    def build_graph(self) -> CompiledStateGraph:
        """The compiled graph of this agent, with a SQLite checkpointer in the work dir."""
        if self._graph is None:
            self.work_dir.mkdir(parents=True, exist_ok=True)
            _make_private(self.work_dir, directory=True)
            checkpoint = self.work_dir / CHECKPOINT_FILE
            self._connection = sqlite3.connect(checkpoint, check_same_thread=False)
            _make_private(checkpoint)
            self._graph = build_graph(
                self._chat_model(),
                checkout=self.checkout,
                work_dir=self.work_dir,
                mode=self.mode,
                skills_dir=self._skills_dir,
                extra_skills=self._extra_skills,
                tools=self._tools,
                on_question=self._on_question,
                checkpointer=SqliteSaver(self._connection),
                shell_env=self._shell_env,
                shell_timeout=self._shell_timeout,
            )
        return self._graph

    # --- runs ------------------------------------------------------------

    def run(self, skill: str, input: str) -> RunResult:  # the skills call it the input
        """Run `skill` on `input` and return the result."""
        for _ in self.stream(skill, input):
            pass
        return self.result

    async def arun(self, skill: str, input: str) -> RunResult:
        """`run()` for async callers. The run itself executes in a worker thread."""
        return await asyncio.to_thread(self.run, skill, input)

    def resume(self, answer: str) -> RunResult:
        """Answer the question a `WAITING` run stopped at, and continue it."""
        for _ in self.stream_resume(answer):
            pass
        return self.result

    @property
    def result(self) -> RunResult:
        """The result of the last run of this agent."""
        if self._result is None:
            raise UsageError(
                "no run has finished on this agent yet",
                hint="call run() or stream() first",
            )
        return self._result

    def stream(self, skill: str, input: str) -> Iterator[StepEvent]:
        """Run `skill` on `input`, yielding events as the run progresses.

        The last event is `run_finished`; its `data` is the result, also kept in `result`.
        """
        info = self._skill(skill)
        if not input.strip():
            raise UsageError(
                "the input is empty",
                hint="give an attack description, a CVE or an ATT&CK id",
            )
        if self._check_model:
            self.preflight()
        state = {
            "skill": info.name,
            "input": input,
            "thread_id": self.thread_id,
            "started": time.time(),
            "pending": None,
        }
        yield StepEvent(
            "run_started",
            name=info.name,
            data={
                "input": input,
                "mode": self.mode,
                "work_dir": str(self.work_dir),
                "thread_id": self.thread_id,
                "model_limits": model_limits(self._chat_model()),
            },
        )
        prompt = run_prompt(
            info, input, mode=self.mode, checkout=self.checkout, work_dir=self.work_dir
        )
        yield from self._drive({"messages": [HumanMessage(prompt)]}, info, state)

    def stream_resume(self, answer: str) -> Iterator[StepEvent]:
        """`resume()` as an event stream."""
        state = self._read_state()
        if state["pending"] is None:
            raise UsageError(
                f"thread {state['thread_id']} is not waiting for an answer"
            )
        self.thread_id = state["thread_id"]
        info = self._skill(state["skill"])
        payload: Any
        if state["pending"] != "interrupt":
            payload = {"messages": [HumanMessage(answer)]}
        elif state.get("interrupt_id"):
            # By id: one model turn can leave several questions pending, and this answers the one shown.
            payload = Command(resume={state["interrupt_id"]: answer})
        else:
            payload = Command(resume=answer)
        yield from self._drive(payload, info, state)

    # --- internals -------------------------------------------------------

    def _skill(self, name: str) -> SkillInfo:
        skills = {info.name: info for info in self.list_skills()}
        if name not in skills:
            raise UsageError(
                f"unknown skill '{name}'", hint=f"available skills: {', '.join(skills)}"
            )
        return skills[name]

    def _state_path(self) -> Path:
        return self.work_dir / STATE_FILE

    def _read_state(self) -> dict[str, Any]:
        try:
            state: dict[str, Any] = json.loads(
                self._state_path().read_text(encoding="utf-8")
            )
        except FileNotFoundError as exc:
            raise UsageError(
                f"no run to resume in {self.work_dir}",
                hint="pass the work dir of the waiting run",
            ) from exc
        return state

    def _redactor(self) -> Redactor:
        secrets = [
            value for name, value in os.environ.items() if is_secret_env_name(name)
        ]
        key_file = self._model_options["api_key_file"] or os.environ.get(
            API_KEY_FILE_ENV
        )
        if key_file and Path(key_file).is_file():
            secrets.append(Path(key_file).read_text(encoding="utf-8").strip())
        return Redactor(
            secret for secret in secrets if len(secret) >= MIN_SECRET_LENGTH
        )

    def _base_result(
        self, state: dict[str, Any], status: str, **fields: Any
    ) -> RunResult:
        questions = self.work_dir / QUESTIONS_FILE
        return RunResult(
            status=status,
            skill=state["skill"],
            input=state["input"],
            mode=self.mode,
            model=model_label(
                self._model or os.environ.get(MODEL_ENV) or self._chat_model()
            ),
            work_dir=str(self.work_dir),
            thread_id=state["thread_id"],
            questions_path=str(questions) if questions.is_file() else None,
            **fields,
        )

    def _collect(self, state: dict[str, Any]) -> RunResult:
        report = find_report(self.work_dir, self.checkout, since=state["started"])
        if report is None:
            return self._base_result(
                state, "NO_REPORT", reason="the run ended without writing report.md"
            )
        parsed = parse_report(report, work_dir=self.work_dir, checkout=self.checkout)
        if parsed.status is None:
            return self._base_result(
                state,
                "NO_REPORT",
                report_path=str(report),
                reason=f"the first line of report.md carries no status: '{parsed.first_line[:120]}'",
            )
        checks = self._check_report(state["skill"], parsed.status, report, parsed.rules)
        return self._base_result(
            state,
            parsed.status,
            report_path=str(report),
            rule_id=parsed.rule_id,
            title=parsed.title,
            rules=parsed.rules,
            evidence=parsed.evidence,
            checked_status=verify.checked_status(parsed.status, checks),
            checks=[check.to_dict() for check in checks],
        )

    def _check_report(
        self, skill: str, status: str, report: Path, rules: list[str]
    ) -> list[verify.ReportCheck]:
        """The runner's own checks of a reported COMPLETE (`verify.py`); none for other statuses and skills."""
        if status != "COMPLETE" or skill not in verify.CHECKED_SKILLS:
            return []
        try:
            return verify.check_complete(
                report,
                rules,
                skill_dir=self._skill(skill).path,
                compile_rule=verify.compile_with_checkout(self.checkout),
                docker=verify.docker_reachable(),
            )
        # The checks inform the result; they never turn it into ERROR.
        except Exception as exc:  # noqa: BLE001
            return [
                verify.ReportCheck(
                    "checks",
                    False,
                    f"the checks could not run: {type(exc).__name__}: {exc}",
                )
            ]

    def _waiting(
        self,
        state: dict[str, Any],
        question: Question,
        pending: str,
        redactor: Redactor,
        interrupt_id: str | None = None,
    ) -> RunResult:
        state["pending"] = pending
        state["interrupt_id"] = interrupt_id
        shown = {
            k: redactor.clean(v) if isinstance(v, str) else v
            for k, v in question.to_dict().items()
        }
        return self._base_result(
            state, "WAITING", question=shown, reason="the run is waiting for an answer"
        )

    def _advance(
        self, payload: Any, parser: EventParser, turn: dict[str, Any], seen: set[str]
    ) -> Iterator[StepEvent]:
        config = {"configurable": {"thread_id": self.thread_id}}
        graph = self.build_graph()
        # An update can send earlier messages again: deepagents and create_agent clear the history
        # and re-send it, repaired, to patch a dangling tool call, sometimes together with a new
        # model reply. A replayed message keeps its id, so only messages with an id not seen yet
        # are new; the ones already in the checkpoint were handled when they first arrived.
        snapshot = graph.get_state(config)
        values = (
            snapshot.values
            if snapshot is not None and isinstance(snapshot.values, dict)
            else {}
        )
        seen.update(
            m.id
            for m in values.get("messages") or []
            if isinstance(m, BaseMessage) and m.id
        )
        for namespace, update in graph.stream(
            payload, config, stream_mode="updates", subgraphs=True
        ):
            for node, value in update.items():
                if node == "__interrupt__":
                    turn["interrupts"].extend(value)
                    continue
                messages = value.get("messages") if isinstance(value, dict) else None
                messages = messages if isinstance(messages, list) else []
                for message in messages:
                    if isinstance(message, BaseMessage) and not isinstance(
                        message, RemoveMessage
                    ):
                        if message.id is not None:
                            if message.id in seen:
                                continue
                            seen.add(message.id)
                        if isinstance(message, AIMessage):
                            cut = output_limit_cut(message)
                            if not namespace:
                                turn["text"] = message_text(message)
                                turn["cut"] = cut is not None
                            if cut is not None:
                                limit = model_limits(self._chat_model())["max_tokens"]
                                yield StepEvent(
                                    "model_limit",
                                    data={
                                        "reason": "max_tokens",
                                        "max_tokens": limit,
                                        "finish_reason": cut,
                                    },
                                )
                        yield from parser.feed(message)

    def _drive(
        self, payload: Any, info: SkillInfo, state: dict[str, Any]
    ) -> Iterator[StepEvent]:
        self.build_graph()
        redactor = self._redactor()
        parser = EventParser(info, redactor, state.get("steps_seen", []))
        state["pending"] = None
        state["interrupt_id"] = None
        questions = 0
        seen: set[str] = set()
        try:
            while True:
                turn: dict[str, Any] = {"interrupts": [], "text": "", "cut": False}
                yield from self._advance(payload, parser, turn, seen)
                if turn["interrupts"]:
                    # Several tool calls of one model turn can each interrupt. One question is shown
                    # per WAITING result; the others stay pending and come back after its answer.
                    pending = turn["interrupts"][0]
                    value = pending.value
                    question = Question(
                        text=value["question"],
                        recommended_answer=value["recommended_answer"],
                        kind=value["kind"],
                        command=value["command"],
                    )
                    result = self._waiting(
                        state, question, "interrupt", redactor, pending.id
                    )
                    break
                text = turn["text"].strip()
                answered = (
                    find_report(self.work_dir, self.checkout, since=state["started"])
                    is not None
                )
                if turn["cut"] and not answered:
                    # The reply stopped at max_tokens: its text, or a tool call cut in half, is not
                    # where the model meant to end its turn.
                    cut = state.get("cut_turns", 0)
                    if cut >= MAX_CUT_TURNS:
                        result = self._base_result(
                            state,
                            "NO_REPORT",
                            reason=f"the model reached the output token limit (max_tokens) in {cut + 1} turns and wrote no report",
                        )
                        break
                    state["cut_turns"] = cut + 1
                    yield StepEvent(
                        "nudge",
                        data={
                            "reason": "max_tokens",
                            "message": CUT_TURN_NUDGE,
                            "count": cut + 1,
                            "limit": MAX_CUT_TURNS,
                        },
                    )
                    payload = {"messages": [HumanMessage(CUT_TURN_NUDGE)]}
                    continue
                if not text and not answered:
                    # A turn with no text and no tool call: some models (a reasoning model whose
                    # thoughts arrive in a field the client drops) stop mid-run this way.
                    empty = state.get("empty_turns", 0)
                    if empty >= MAX_EMPTY_TURNS:
                        result = self._base_result(
                            state,
                            "NO_REPORT",
                            reason=f"the model ended {empty + 1} turns with no text and no tool call and wrote no report",
                        )
                        break
                    state["empty_turns"] = empty + 1
                    yield StepEvent(
                        "nudge",
                        data={
                            "reason": "empty_turn",
                            "message": EMPTY_TURN_NUDGE,
                            "count": empty + 1,
                            "limit": MAX_EMPTY_TURNS,
                        },
                    )
                    payload = {"messages": [HumanMessage(EMPTY_TURN_NUDGE)]}
                    continue
                if not text.endswith("?") or answered:
                    result = self._collect(state)
                    break
                # A model that ignored ask_user and ended its turn on a question.
                questions += 1
                question = Question(text=text)
                yield StepEvent(
                    "question",
                    data={"question": redactor.clean(text), "recommended_answer": ""},
                )
                if self.mode == "unattended":
                    record_question(self.work_dir, question, _UNATTENDED_REPLY)
                    answer = _UNATTENDED_REPLY
                elif self._on_question is not None:
                    answer = self._on_question(question)
                else:
                    result = self._waiting(state, question, "text", redactor)
                    break
                if questions > MAX_TEXT_QUESTIONS:
                    result = self._base_result(
                        state,
                        "NO_REPORT",
                        reason=f"the model asked {MAX_TEXT_QUESTIONS + 1} plain-text questions and wrote no report",
                    )
                    break
                payload = {"messages": [HumanMessage(answer)]}
        # A run reports any failure as a typed ERROR result.
        except Exception as exc:  # noqa: BLE001
            failure = f"{type(exc).__name__}: {exc}"
            if _is_timeout(exc):
                limit = model_limits(self._chat_model())["request_timeout"]
                yield StepEvent(
                    "model_limit", data={"reason": "timeout", "request_timeout": limit}
                )
                after = f" after {limit} s" if limit else ""
                failure = (
                    f"each attempt of the model call timed out{after} (request_timeout) and the client's "
                    f"retries were used up: {failure}"
                )
            result = self._base_result(state, "ERROR", reason=redactor.clean(failure))
        yield from parser.finish(result.status in SKILL_STATUSES)
        state["steps_seen"] = parser.emitted_steps
        self._state_path().write_text(json.dumps(state), encoding="utf-8")
        _make_private(self._state_path())
        self._result = result
        yield StepEvent("run_finished", name=info.name, data=result.to_dict())
