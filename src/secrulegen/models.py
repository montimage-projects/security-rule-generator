"""Model resolution. No provider is hard-coded: the model comes from the caller or the environment."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from langchain.chat_models import init_chat_model
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.tools import tool

from .errors import ModelPreflightError, UsageError

MODEL_ENV = "SECRULEGEN_MODEL"
BASE_URL_ENV = "SECRULEGEN_BASE_URL"
API_KEY_FILE_ENV = "SECRULEGEN_API_KEY_FILE"
NUM_CTX_ENV = "SECRULEGEN_NUM_CTX"
CONTEXT_WINDOW_ENV = "SECRULEGEN_CONTEXT_WINDOW"
MAX_TOKENS_ENV = "SECRULEGEN_MAX_TOKENS"
REQUEST_TIMEOUT_ENV = "SECRULEGEN_REQUEST_TIMEOUT"
OLLAMA_HOST_ENV = "OLLAMA_HOST"

DEFAULT_NUM_CTX = 32768
"""Ollama context window. The skills' prompts and tool output do not fit in less."""

DEFAULT_MAX_TOKENS = 32768
"""Output tokens of one call (Ollama, OpenAI-compatible). Leaves a thinking model room to reason and answer."""

DEFAULT_REQUEST_TIMEOUT = 900
"""Seconds per attempt of an OpenAI-compatible call. The call does not stream, so this bounds the whole call."""

DEFAULT_OLLAMA_REQUEST_TIMEOUT = 1800
"""Seconds Ollama may send nothing. Its calls stream, and the prompt evaluation of a large context on a
laptop took 750 s before the first chunk."""

OPENAI_COMPATIBLE_MAX_RETRIES = 1
"""Retries of an OpenAI-compatible call. The client's default of 2 would triple the time a stuck call costs."""

_CUT_MARKERS = (
    ("finish_reason", "length"),
    ("stop_reason", "max_tokens"),
    ("done_reason", "length"),
)
"""Response metadata of a reply cut at the output limit: OpenAI-compatible, Anthropic, Ollama."""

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
        raise UsageError(
            f"cannot read the API key file {path}: {exc.strerror}"
        ) from exc
    if not key:
        raise UsageError(f"the API key file {path} is empty")
    return key


def _ollama_url(host: str) -> str:
    return host if "://" in host else f"http://{host}"


def model_label(model: str | BaseChatModel) -> str:
    """A printable name for the model. It never contains a key."""
    return model if isinstance(model, str) else type(model).__name__


def _seconds(value: Any) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return int(value) if float(value).is_integer() else value


def model_limits(model: BaseChatModel) -> dict[str, int | float | None]:
    """The output-token limit and the request timeout in force on `model`; None where it sets none."""
    max_tokens = getattr(model, "num_predict", None) or getattr(
        model, "max_tokens", None
    )
    client_kwargs = getattr(model, "client_kwargs", None) or {}
    timeout = (
        client_kwargs.get("timeout")
        or getattr(model, "request_timeout", None)
        or getattr(model, "default_request_timeout", None)
    )
    return {
        "max_tokens": max_tokens if isinstance(max_tokens, int) else None,
        "request_timeout": _seconds(timeout),
    }


def output_limit_cut(message: AIMessage) -> str | None:
    """The provider's stop reason when `message` was cut at the output-token limit, else None."""
    metadata = message.response_metadata or {}
    for key, value in _CUT_MARKERS:
        if metadata.get(key) == value:
            return value
    return None


def resolve_model(
    model: str | BaseChatModel | None = None,
    *,
    base_url: str | None = None,
    api_key_file: str | os.PathLike[str] | None = None,
    num_ctx: int | None = None,
    context_window: int | None = None,
    max_tokens: int | None = None,
    request_timeout: int | None = None,
    env: Mapping[str, str] | None = None,
) -> BaseChatModel:
    """Return a LangChain chat model.

    `model` is a chat model object (returned as is) or a `provider:model` string resolved with
    `init_chat_model`. Each option falls back to its environment variable: `SECRULEGEN_MODEL`,
    `SECRULEGEN_BASE_URL`, `SECRULEGEN_API_KEY_FILE`, `SECRULEGEN_NUM_CTX`,
    `SECRULEGEN_CONTEXT_WINDOW`, `SECRULEGEN_MAX_TOKENS`, `SECRULEGEN_REQUEST_TIMEOUT`.

    `max_tokens` limits the output tokens of one model call and `request_timeout` the seconds of
    one call.

    - `ollama:<tag>`: `base_url` or `$OLLAMA_HOST`; `num_ctx` sets the context window.
      `max_tokens` becomes `num_predict` (default 32768) and `request_timeout` the HTTP client's
      timeout (default 1800 s, the longest wait for the next chunk of the streamed reply).
    - `openai:<name>` with a `base_url` (vLLM or another OpenAI-compatible server): the Chat
      Completions API is used, and the key defaults to a placeholder. `max_tokens` defaults to
      32768, or a quarter of `context_window` when that is smaller, and is reserved out of the
      window given to deepagents (the server rejects a prompt plus `max_tokens` larger than its
      window). `request_timeout` defaults to 900 s per attempt, with one retry.
    - any other provider string goes to `init_chat_model` unchanged; `max_tokens` and
      `request_timeout` are passed only when given, and the provider's defaults apply otherwise.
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
        raise UsageError(
            f"model '{spec}' is not PROVIDER:MODEL", hint="for example ollama:qwen3:14b"
        )
    base_url = base_url or environ.get(BASE_URL_ENV)
    key_file = api_key_file or environ.get(API_KEY_FILE_ENV)
    window = _positive_int(
        "context_window", context_window or environ.get(CONTEXT_WINDOW_ENV)
    )
    output_limit = _positive_int(
        "max_tokens", max_tokens or environ.get(MAX_TOKENS_ENV)
    )
    timeout = _positive_int(
        "request_timeout", request_timeout or environ.get(REQUEST_TIMEOUT_ENV)
    )
    options: dict[str, Any] = {}
    if key_file:
        options["api_key"] = _read_key(key_file)
    if provider == "ollama":
        window = (
            _positive_int("num_ctx", num_ctx or environ.get(NUM_CTX_ENV))
            or window
            or DEFAULT_NUM_CTX
        )
        options.pop("api_key", None)
        options["num_ctx"] = window
        options["num_predict"] = output_limit or DEFAULT_MAX_TOKENS
        options["client_kwargs"] = {
            "timeout": timeout or DEFAULT_OLLAMA_REQUEST_TIMEOUT
        }
        host = base_url or environ.get(OLLAMA_HOST_ENV)
        if host:
            options["base_url"] = _ollama_url(host)
    elif base_url and provider == "openai":
        options["base_url"] = base_url
        # deepagents and langchain default openai: strings to the Responses API, which
        # OpenAI-compatible servers such as vLLM do not serve.
        options["use_responses_api"] = False
        options.setdefault("api_key", _NO_KEY)
        if window and output_limit and output_limit >= window:
            raise UsageError(
                f"max_tokens {output_limit} leaves no room for the prompt in the context window {window}",
                hint="set --max-tokens well below --context-window, for example a quarter of it",
            )
        output_limit = output_limit or (
            min(DEFAULT_MAX_TOKENS, window // 4) if window else DEFAULT_MAX_TOKENS
        )
        options["max_tokens"] = output_limit
        options["timeout"] = timeout or DEFAULT_REQUEST_TIMEOUT
        options["max_retries"] = OPENAI_COMPATIBLE_MAX_RETRIES
        if window:
            # The server rejects a request whose prompt plus max_tokens exceeds its window, so
            # deepagents must summarise before the input reaches window - max_tokens.
            window -= output_limit
    else:
        if base_url:
            options["base_url"] = base_url
        if output_limit:
            options["max_tokens"] = output_limit
        if timeout:
            options["timeout"] = timeout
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
        reply = model.bind_tools([_ping]).invoke(
            "Call the _ping tool with the value 'ok'."
        )
    except (
        Exception
    ) as exc:  # provider SDKs raise unrelated types; all mean "not usable"
        raise ModelPreflightError(
            f"the model did not answer a tool-call request: {type(exc).__name__}: {exc}",
            hint="check the endpoint (base URL, OLLAMA_HOST), the model name, and that the model supports tools",
        ) from exc
    if not getattr(reply, "tool_calls", None):
        raise ModelPreflightError(
            "the model answered in text and made no tool call",
            hint="choose a model with tool-calling support; the skills need it at every step",
        )
