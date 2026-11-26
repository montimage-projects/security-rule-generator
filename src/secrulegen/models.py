"""Model resolution. No provider is hard-coded: the model comes from the caller or the environment."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from langchain.chat_models import init_chat_model
from langchain_core.language_models import BaseChatModel
from langchain_core.tools import tool

from .errors import ModelPreflightError, UsageError

MODEL_ENV = "SECRULEGEN_MODEL"
BASE_URL_ENV = "SECRULEGEN_BASE_URL"
API_KEY_FILE_ENV = "SECRULEGEN_API_KEY_FILE"
NUM_CTX_ENV = "SECRULEGEN_NUM_CTX"
CONTEXT_WINDOW_ENV = "SECRULEGEN_CONTEXT_WINDOW"
OLLAMA_HOST_ENV = "OLLAMA_HOST"

DEFAULT_NUM_CTX = 32768
"""Ollama context window. The skills' prompts and tool output do not fit in less."""

_NO_KEY = "EMPTY"


def _positive_int(label: str, value: int | str | None) -> int | None:
    if value is None or value == "":
        return None
    try:
        number = int(value)
    except ValueError:
        number = 0
    if number <= 0:
        raise UsageError(f"{label} must be a positive integer, got '{value}'")
    return number


def _read_key(api_key_file: str | os.PathLike[str]) -> str:
    path = Path(api_key_file).expanduser()
    try:
        key = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise UsageError(f"cannot read the API key file {path}: {exc.strerror}") from exc
    if not key:
        raise UsageError(f"the API key file {path} is empty")
    return key


def _ollama_url(host: str) -> str:
    return host if "://" in host else f"http://{host}"


def model_label(model: str | BaseChatModel) -> str:
    """A printable name for the model. It never contains a key."""
    return model if isinstance(model, str) else type(model).__name__


def resolve_model(
    model: str | BaseChatModel | None = None,
    *,
    base_url: str | None = None,
    api_key_file: str | os.PathLike[str] | None = None,
    num_ctx: int | None = None,
    context_window: int | None = None,
    env: Mapping[str, str] | None = None,
) -> BaseChatModel:
    """Return a LangChain chat model.

    `model` is a chat model object (returned as is) or a `provider:model` string resolved with
    `init_chat_model`. Each option falls back to its environment variable: `SECRULEGEN_MODEL`,
    `SECRULEGEN_BASE_URL`, `SECRULEGEN_API_KEY_FILE`, `SECRULEGEN_NUM_CTX`,
    `SECRULEGEN_CONTEXT_WINDOW`.

    - `ollama:<tag>`: `base_url` or `$OLLAMA_HOST`; `num_ctx` sets the context window.
    - `openai:<name>` with a `base_url` (vLLM or another OpenAI-compatible server): the Chat
      Completions API is used, and the key defaults to a placeholder.
    - any other provider string goes to `init_chat_model` unchanged.
    """
    if isinstance(model, BaseChatModel):
        return model
    environ = os.environ if env is None else env
    spec = model or environ.get(MODEL_ENV)
    if not spec:
        raise UsageError(
            "no model configured",
            hint=f"pass --model PROVIDER:MODEL (model=) or set {MODEL_ENV}, "
            "for example anthropic:<model>, ollama:<tag> or openai:<served-name> with --base-url",
        )
    provider, _, name = spec.partition(":")
    if not provider or not name:
        raise UsageError(f"model '{spec}' is not PROVIDER:MODEL", hint="for example ollama:qwen3:14b")
    base_url = base_url or environ.get(BASE_URL_ENV)
    key_file = api_key_file or environ.get(API_KEY_FILE_ENV)
    window = _positive_int("context_window", context_window or environ.get(CONTEXT_WINDOW_ENV))
    options: dict[str, Any] = {}
    if key_file:
        options["api_key"] = _read_key(key_file)
    if provider == "ollama":
        window = _positive_int("num_ctx", num_ctx or environ.get(NUM_CTX_ENV)) or window or DEFAULT_NUM_CTX
        options.pop("api_key", None)
        options["num_ctx"] = window
        host = base_url or environ.get(OLLAMA_HOST_ENV)
        if host:
            options["base_url"] = _ollama_url(host)
    elif base_url:
        options["base_url"] = base_url
        if provider == "openai":
            # deepagents and langchain default openai: strings to the Responses API, which
            # OpenAI-compatible servers such as vLLM do not serve.
            options["use_responses_api"] = False
            options.setdefault("api_key", _NO_KEY)
    if window:
        # deepagents sizes its summarisation trigger and tool-result eviction from this.
        options["profile"] = {"max_input_tokens": window}
    try:
        return init_chat_model(spec, **options)
    except (ValueError, ImportError) as exc:
        raise UsageError(
            f"cannot build the model '{spec}': {str(exc).splitlines()[0]}",
            hint="anthropic, openai and ollama are installed; another provider needs its langchain package",
        ) from exc


@tool
def _ping(value: str) -> str:
    """Return the value."""
    return value


def preflight_model(model: BaseChatModel) -> None:
    """Send one turn that must come back as a tool call. Raises `ModelPreflightError` otherwise."""
    try:
        reply = model.bind_tools([_ping]).invoke("Call the _ping tool with the value 'ok'.")
    except Exception as exc:  # provider SDKs raise unrelated types; all mean "not usable"
        raise ModelPreflightError(
            f"the model did not answer a tool-call request: {type(exc).__name__}: {exc}",
            hint="check the endpoint (base URL, OLLAMA_HOST), the model name, and that the model supports tools",
        ) from exc
    if not getattr(reply, "tool_calls", None):
        raise ModelPreflightError(
            "the model answered in text and made no tool call",
            hint="choose a model with tool-calling support; the skills need it at every step",
        )
