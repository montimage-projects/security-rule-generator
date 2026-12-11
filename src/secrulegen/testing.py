"""A scripted chat model for tests and offline examples. It calls no provider."""

from __future__ import annotations

import itertools
from collections.abc import Iterable, Sequence
from typing import Any

from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage

_call_ids = itertools.count(1)


class ScriptedModel(GenericFakeChatModel):
    """Replays a fixed list of messages, one per model turn, and accepts any tools."""

    def bind_tools(self, tools: Sequence[Any], **kwargs: Any) -> ScriptedModel:
        return self


def scripted_model(script: Iterable[AIMessage]) -> ScriptedModel:
    """Build a model that answers with `script`, in order. Subagents share the same script."""
    return ScriptedModel(messages=iter(list(script)))


def tool_call(name: str, call_id: str | None = None, **args: Any) -> AIMessage:
    """One model turn that calls the tool `name` with `args`."""
    identifier = call_id or f"call-{next(_call_ids)}"
    return AIMessage(
        content="", tool_calls=[{"name": name, "args": args, "id": identifier}]
    )


def say(text: str) -> AIMessage:
    """One model turn that only prints `text`."""
    return AIMessage(content=text)
