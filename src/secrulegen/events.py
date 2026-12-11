"""Stream events: what a run reports while it works."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from langchain_core.messages import AIMessage, BaseMessage, ToolMessage

from .skills import SkillInfo

_STEP_BLOCK = re.compile(r"^\W*Step (\d+) [—–-] (.+?)\s*$", re.MULTILINE)
_STEP_RESULT = re.compile(r"^\s*Result:\s*(PASS|FAIL|PARTIAL)\b", re.MULTILINE)
_TEST_LINE = re.compile(r"^(PASS|FAIL)\s+(.+?)\s*$", re.MULTILINE)
_TEST_RESULT = re.compile(r"^RESULT\s+(\S+)\s*$", re.MULTILINE)


@dataclass(frozen=True)
class StepEvent:
    """One event of a run.

    `type` is one of `run_started`, `skill_loaded`, `step`, `command`, `test_result`,
    `question`, `nudge`, `model_limit`, `run_finished`. `step` and `name` are set on `step`
    events; `data` holds the rest (for a `step` event: `source` is `report` for a printed Step Completion Report,
    `tool` for a step derived from the file or script the model used, or `inferred` for a
    completion-coverage event emitted when the final report exists).
    """

    type: str
    step: int | None = None
    name: str | None = None
    data: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "step": self.step,
            "name": self.name,
            "data": dict(self.data),
        }


def message_text(message: BaseMessage) -> str:
    """The text of a message, whether its content is a string or a list of blocks."""
    content = message.content
    if isinstance(content, str):
        return content
    return "".join(
        block.get("text", "") for block in content if isinstance(block, dict)
    )


class Redactor:
    """Replaces known secret values in text, so a key the agent got hold of is not printed."""

    def __init__(self, secrets: Iterable[str]) -> None:
        self._secrets = sorted(
            {s for s in secrets if len(s) >= 8}, key=len, reverse=True
        )

    def clean(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, "[redacted]")
        return text


class EventParser:
    """Turns the messages of a run into events.

    Steps come from the Step Completion Report blocks the model prints and from tool activity
    (reading a reference file or running a script that one step of SKILL.md names). When a run
    reaches a final report, `finish()` adds clearly labelled inferred events for steps that had
    no direct evidence, so consumers can follow every step of the workflow without mistaking the
    inference for a model-reported result.
    """

    def __init__(
        self, skill: SkillInfo, redactor: Redactor, emitted: Iterable[int] = ()
    ) -> None:
        self._skill = skill
        self._redactor = redactor
        self._current = max(emitted, default=0)
        self._names = {step.number: step.name for step in skill.steps}
        self._emitted: set[int] = set(emitted)

    @property
    def emitted_steps(self) -> list[int]:
        """The step numbers already reported, including completion-coverage events."""
        return sorted(self._emitted)

    def _step_event(self, number: int, name: str | None, **data: Any) -> StepEvent:
        self._current = max(self._current, number)
        self._emitted.add(number)
        return StepEvent(
            "step", step=number, name=name or self._names.get(number), data=data
        )

    def _step_for(self, file_name: str, kind: str) -> int | None:
        naming = [s.number for s in self._skill.steps if file_name in getattr(s, kind)]
        if not naming:
            return None
        # A file named by several steps counts for the first of them not yet passed.
        return next((n for n in naming if n >= self._current), naming[-1])

    def _tool_step(self, text: str) -> StepEvent | None:
        for kind, pattern in (
            ("references", r"references/([\w.-]+\.md)"),
            ("scripts", r"([\w.-]+\.(?:sh|py))"),
        ):
            for file_name in re.findall(pattern, text):
                number = self._step_for(file_name, kind)
                if number is not None:
                    return self._step_event(number, None, source="tool", file=file_name)
        return None

    def _from_ai(self, message: AIMessage) -> list[StepEvent]:
        events: list[StepEvent] = []
        text = message_text(message)
        blocks = list(_STEP_BLOCK.finditer(text))
        for index, block in enumerate(blocks):
            number = int(block.group(1))
            if number not in self._names:
                continue
            end = blocks[index + 1].start() if index + 1 < len(blocks) else len(text)
            result = _STEP_RESULT.search(text, block.end(), end)
            events.append(
                self._step_event(
                    number,
                    block.group(2),
                    source="report",
                    result=result.group(1) if result else None,
                )
            )
        for call in message.tool_calls:
            args = call["args"]
            if call["name"] == "execute":
                command = self._redactor.clean(str(args.get("command", "")))
                events.append(StepEvent("command", data={"command": command}))
                step = self._tool_step(command)
            elif call["name"] == "read_file":
                path = str(args.get("file_path", ""))
                if path.endswith(f"{self._skill.name}/SKILL.md"):
                    events.append(
                        StepEvent(
                            "skill_loaded", name=self._skill.name, data={"path": path}
                        )
                    )
                step = self._tool_step(path)
            elif call["name"] == "ask_user":
                question = self._redactor.clean(str(args.get("question", "")))
                recommended = self._redactor.clean(
                    str(args.get("recommended_answer", ""))
                )
                events.append(
                    StepEvent(
                        "question",
                        data={"question": question, "recommended_answer": recommended},
                    )
                )
                step = None
            else:
                step = None
            if step:
                events.append(step)
        return events

    def _from_tool(self, message: ToolMessage) -> list[StepEvent]:
        if message.name != "execute":
            return []
        text = message_text(message)
        events = [
            StepEvent(
                "test_result",
                data={"status": m.group(1), "check": self._redactor.clean(m.group(2))},
            )
            for m in _TEST_LINE.finditer(text)
        ]
        events.extend(
            StepEvent("test_result", data={"status": m.group(1), "check": "RESULT"})
            for m in _TEST_RESULT.finditer(text)
        )
        return events

    def feed(self, message: BaseMessage) -> list[StepEvent]:
        """Return the events one message carries."""
        if isinstance(message, AIMessage):
            return self._from_ai(message)
        if isinstance(message, ToolMessage):
            return self._from_tool(message)
        return []

    def finish(self, complete: bool) -> list[StepEvent]:
        """Return completion-coverage events for steps with no direct evidence.

        They are emitted only when the run wrote a final report. `source` is `inferred` and
        `result` is `None`: these events close the ordered workflow's observability gaps, but
        are not evidence that the model printed or ran anything for that step.
        """
        if not complete:
            return []
        events = []
        for step in self._skill.steps:
            if step.number in self._emitted:
                continue
            self._emitted.add(step.number)
            events.append(
                StepEvent(
                    "step",
                    step=step.number,
                    name=step.name,
                    data={
                        "source": "inferred",
                        "result": None,
                        "reason": "no direct step evidence before the final report",
                    },
                )
            )
        return events
