"""Questions and approvals: the `ask_user` tool and the three ways a question gets its answer."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from langchain_core.tools import BaseTool, StructuredTool
from langgraph.types import interrupt

Mode = Literal["unattended", "interactive"]

QUESTIONS_FILE = "questions.md"
_YES = frozenset({"y", "yes", "approve", "approved", "ok"})


@dataclass(frozen=True)
class Question:
    """A question the run asks.

    `kind` is `question` (a skill gate such as the Step 3 design approval) or `approval`
    (a push, pull-request or issue command, given in `command`).
    """

    text: str
    recommended_answer: str = ""
    kind: Literal["question", "approval"] = "question"
    command: str | None = None

    def to_dict(self) -> dict[str, str | None]:
        return {
            "kind": self.kind,
            "question": self.text,
            "recommended_answer": self.recommended_answer,
            "command": self.command,
        }


OnQuestion = Callable[[Question], str]


def is_yes(answer: str) -> bool:
    """True when an approval answer is an explicit yes."""
    return answer.strip().lower() in _YES


def record_question(work_dir: Path, question: Question, answer: str) -> Path:
    """Append a question and the answer used to `$WORK/questions.md` (the skills' unattended contract)."""
    path = work_dir / QUESTIONS_FILE
    with path.open("a", encoding="utf-8") as handle:
        handle.write(
            f"## Question\n\n{question.text.strip()}\n\nAnswer used: {answer.strip()}\n\n"
        )
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return path


class Answerer:
    """Answers a question according to the run mode."""

    def __init__(
        self, mode: Mode, work_dir: Path, on_question: OnQuestion | None
    ) -> None:
        self.mode = mode
        self.work_dir = work_dir
        self.on_question = on_question

    def ask(self, question: Question) -> str:
        """Unattended: log and use the recommended answer. Interactive: the callback, else a LangGraph interrupt."""
        if self.mode == "unattended":
            record_question(self.work_dir, question, question.recommended_answer)
            return question.recommended_answer
        if self.on_question is not None:
            return self.on_question(question)
        return str(interrupt(question.to_dict()))


def make_ask_user_tool(answerer: Answerer) -> BaseTool:
    """Build the `ask_user` tool the run prompt tells the model to use for every question."""

    def ask_user(question: str, recommended_answer: str) -> str:
        """Ask the user a question or request an approval, and return the answer.

        Use this for every question, clarification and approval gate of the skill. Never ask
        in plain text. In an unattended run the recommended answer is recorded and returned.
        """
        return answerer.ask(
            Question(text=question, recommended_answer=recommended_answer)
        )

    return StructuredTool.from_function(ask_user)
