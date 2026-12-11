"""Model configuration (amendments B9, B9+, B10): providers, context window, key file, preflight."""

from __future__ import annotations

from pathlib import Path

import pytest
from deepagents.middleware.summarization import compute_summarization_defaults
from langchain.chat_models import init_chat_model
from langchain_anthropic import ChatAnthropic
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_ollama import ChatOllama
from langchain_openai import ChatOpenAI

from secrulegen import ModelPreflightError, UsageError, resolve_model
from secrulegen.models import model_limits, output_limit_cut, preflight_model
from secrulegen.testing import say, scripted_model, tool_call

KEY = "test-key-0123456789abcdef"


def test_ollama_model_takes_its_host_from_the_environment_and_the_default_window() -> (
    None
):
    model = resolve_model(
        "ollama:qwen3:14b", env={"OLLAMA_HOST": "host.docker.internal:11434"}
    )

    assert isinstance(model, ChatOllama)
    assert (model.model, model.base_url, model.num_ctx) == (
        "qwen3:14b",
        "http://host.docker.internal:11434",
        32768,
    )
    assert model.profile == {"max_input_tokens": 32768}


def test_num_ctx_argument_wins_over_the_environment() -> None:
    env = {"SECRULEGEN_NUM_CTX": "8192"}

    assert resolve_model("ollama:x", env=env).num_ctx == 8192
    assert resolve_model("ollama:x", num_ctx=16384, env=env).num_ctx == 16384


def test_model_argument_wins_over_the_environment() -> None:
    env = {"SECRULEGEN_MODEL": "ollama:from-env"}

    assert resolve_model(None, env=env).model == "from-env"
    assert resolve_model("ollama:from-flag", env=env).model == "from-flag"


def test_summarisation_triggers_below_the_configured_window() -> None:
    model = resolve_model("ollama:x", num_ctx=4096, env={})

    kind, fraction = compute_summarization_defaults(model)["trigger"]

    assert kind == "fraction"
    assert int(model.profile["max_input_tokens"] * fraction) < 4096


def test_openai_compatible_endpoint_uses_chat_completions_and_a_placeholder_key() -> (
    None
):
    model = resolve_model(
        "openai:served-model",
        base_url="http://vllm:8000/v1",
        context_window=16000,
        env={},
    )

    assert isinstance(model, ChatOpenAI)
    assert model.use_responses_api is False
    assert model.openai_api_base == "http://vllm:8000/v1"
    assert model.openai_api_key.get_secret_value() == "EMPTY"
    # A quarter of the window is the output-token reserve (#68): deepagents sees the rest.
    assert model.profile == {"max_input_tokens": 12000}


def test_openai_compatible_model_gets_the_default_call_limits() -> None:
    model = resolve_model("openai:served-model", base_url="http://vllm:8000/v1", env={})

    assert (model.max_tokens, model.request_timeout, model.max_retries) == (
        32768,
        900,
        1,
    )
    assert (
        model._get_request_payload([HumanMessage("hi")])["max_completion_tokens"]
        == 32768
    )
    assert model_limits(model) == {"max_tokens": 32768, "request_timeout": 900}


def test_openai_compatible_max_tokens_is_reserved_out_of_the_context_window() -> None:
    small = resolve_model(
        "openai:m", base_url="http://h/v1", context_window=32768, env={}
    )
    large = resolve_model(
        "openai:m", base_url="http://h/v1", context_window=131072, env={}
    )
    given = resolve_model(
        "openai:m",
        base_url="http://h/v1",
        context_window=131072,
        max_tokens=16384,
        env={},
    )

    assert (small.max_tokens, small.profile) == (8192, {"max_input_tokens": 24576})
    assert (large.max_tokens, large.profile) == (32768, {"max_input_tokens": 98304})
    assert (given.max_tokens, given.profile) == (16384, {"max_input_tokens": 114688})


def test_openai_compatible_max_tokens_below_the_window_is_accepted() -> None:
    model = resolve_model(
        "openai:m",
        base_url="http://h/v1",
        context_window=16000,
        max_tokens=15999,
        env={},
    )

    assert model.profile == {"max_input_tokens": 1}


def test_max_tokens_that_fills_the_context_window_is_a_usage_error() -> None:
    with pytest.raises(
        UsageError,
        match="max_tokens 16000 leaves no room for the prompt in the context window 16000",
    ) as error:
        resolve_model(
            "openai:m",
            base_url="http://h/v1",
            context_window=16000,
            max_tokens=16000,
            env={},
        )

    assert "--max-tokens" in (error.value.hint or "")


def test_explicit_call_limits_reach_the_openai_compatible_request() -> None:
    model = resolve_model(
        "openai:m", base_url="http://h/v1", max_tokens=4096, request_timeout=120, env={}
    )

    assert (model.max_tokens, model.request_timeout, model.max_retries) == (
        4096,
        120,
        1,
    )
    assert (
        model._get_request_payload([HumanMessage("hi")])["max_completion_tokens"]
        == 4096
    )


def test_ollama_model_gets_the_default_call_limits() -> None:
    model = resolve_model("ollama:x", env={})

    assert (model.num_predict, model.client_kwargs) == (32768, {"timeout": 1800})
    assert model.profile == {"max_input_tokens": 32768}
    assert model_limits(model) == {"max_tokens": 32768, "request_timeout": 1800}


def test_explicit_call_limits_reach_the_ollama_model() -> None:
    model = resolve_model("ollama:x", max_tokens=2048, request_timeout=60, env={})

    assert (model.num_predict, model.client_kwargs["timeout"]) == (2048, 60)


def test_call_limits_reach_an_anthropic_model_only_when_given() -> None:
    env = {"ANTHROPIC_API_KEY": KEY}
    bare = init_chat_model("anthropic:claude-x", api_key=KEY)

    default = resolve_model("anthropic:claude-x", env=env)
    given = resolve_model(
        "anthropic:claude-x", max_tokens=2048, request_timeout=60, env=env
    )

    assert isinstance(given, ChatAnthropic)
    assert (default.max_tokens, default.default_request_timeout) == (
        bare.max_tokens,
        None,
    )
    assert (given.max_tokens, given.default_request_timeout) == (2048, 60)


def test_call_limits_come_from_the_environment_and_the_argument_wins() -> None:
    env = {"SECRULEGEN_MAX_TOKENS": "1024", "SECRULEGEN_REQUEST_TIMEOUT": "30"}

    from_env = resolve_model("openai:m", base_url="http://h/v1", env=env)
    from_args = resolve_model(
        "openai:m", base_url="http://h/v1", max_tokens=2048, request_timeout=60, env=env
    )

    assert (from_env.max_tokens, from_env.request_timeout) == (1024, 30)
    assert (from_args.max_tokens, from_args.request_timeout) == (2048, 60)


@pytest.mark.parametrize(
    ("name", "variable"),
    [
        ("max_tokens", "SECRULEGEN_MAX_TOKENS"),
        ("request_timeout", "SECRULEGEN_REQUEST_TIMEOUT"),
    ],
)
@pytest.mark.parametrize("value", ["0", "-5", "many"])
def test_a_non_positive_call_limit_is_a_usage_error(
    name: str, variable: str, value: str
) -> None:
    with pytest.raises(
        UsageError, match=f"{name} must be a positive integer, got '{value}'"
    ):
        resolve_model("ollama:x", env={variable: value})


@pytest.mark.parametrize(
    ("metadata", "cut"),
    [
        ({"finish_reason": "length"}, "length"),
        ({"stop_reason": "max_tokens"}, "max_tokens"),
        ({"done_reason": "length"}, "length"),
        ({"finish_reason": "stop"}, None),
        ({"stop_reason": "end_turn"}, None),
        ({}, None),
    ],
)
def test_a_reply_cut_at_the_output_limit_is_recognised_for_each_provider(
    metadata: dict[str, str], cut: str | None
) -> None:
    assert (
        output_limit_cut(AIMessage(content="partial", response_metadata=metadata))
        == cut
    )


def test_api_key_file_supplies_the_key(tmp_path: Path) -> None:
    key_file = tmp_path / "key"
    key_file.write_text(KEY + "\n", encoding="utf-8")

    model = resolve_model(
        "openai:served-model",
        base_url="http://vllm:8000/v1",
        api_key_file=key_file,
        env={},
    )

    assert model.openai_api_key.get_secret_value() == KEY
    assert KEY not in repr(model)


def test_a_missing_or_empty_key_file_is_a_usage_error(tmp_path: Path) -> None:
    (tmp_path / "empty").write_text("\n", encoding="utf-8")

    with pytest.raises(UsageError, match="cannot read the API key file"):
        resolve_model(
            "openai:m", base_url="http://h/v1", api_key_file=tmp_path / "absent", env={}
        )
    with pytest.raises(UsageError, match="is empty"):
        resolve_model(
            "openai:m", base_url="http://h/v1", api_key_file=tmp_path / "empty", env={}
        )


def test_no_model_is_a_usage_error_that_names_the_option() -> None:
    with pytest.raises(UsageError, match="no model configured") as error:
        resolve_model(None, env={})

    assert "--model" in (error.value.hint or "")
    assert "SECRULEGEN_MODEL" in (error.value.hint or "")


@pytest.mark.parametrize("spec", ["qwen3", "ollama:", ":x"])
def test_a_model_without_provider_and_name_is_a_usage_error(spec: str) -> None:
    with pytest.raises(UsageError, match="is not PROVIDER:MODEL"):
        resolve_model(spec, env={})


@pytest.mark.parametrize("value", ["0", "-5", "many"])
def test_a_non_positive_context_window_is_a_usage_error(value: str) -> None:
    with pytest.raises(UsageError, match="num_ctx must be a positive integer"):
        resolve_model("ollama:x", env={"SECRULEGEN_NUM_CTX": value})


def test_an_unknown_provider_is_a_usage_error() -> None:
    with pytest.raises(UsageError, match="cannot build the model 'nonesuch:x'"):
        resolve_model("nonesuch:x", env={})


def test_a_model_object_is_returned_as_is() -> None:
    model = scripted_model([])

    assert resolve_model(model) is model


def test_preflight_passes_when_the_model_calls_the_tool() -> None:
    preflight_model(scripted_model([tool_call("_ping", value="ok")]))


def test_preflight_fails_when_the_model_answers_in_text() -> None:
    with pytest.raises(ModelPreflightError, match="made no tool call"):
        preflight_model(scripted_model([say("ok")]))


def test_preflight_fails_when_the_model_rejects_tools() -> None:
    model = GenericFakeChatModel(messages=iter([AIMessage(content="ok")]))

    with pytest.raises(
        ModelPreflightError,
        match="did not answer a tool-call request: NotImplementedError",
    ):
        preflight_model(model)
