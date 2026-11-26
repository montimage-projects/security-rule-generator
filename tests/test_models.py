"""Model configuration (amendments B9, B9+, B10): providers, context window, key file, preflight."""

from __future__ import annotations

from pathlib import Path

import pytest
from deepagents.middleware.summarization import compute_summarization_defaults
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage
from langchain_ollama import ChatOllama
from langchain_openai import ChatOpenAI

from secrulegen import ModelPreflightError, UsageError, resolve_model
from secrulegen.models import preflight_model
from secrulegen.testing import say, scripted_model, tool_call

KEY = "test-key-0123456789abcdef"


def test_ollama_model_takes_its_host_from_the_environment_and_the_default_window() -> None:
    model = resolve_model("ollama:qwen3:14b", env={"OLLAMA_HOST": "host.docker.internal:11434"})

    assert isinstance(model, ChatOllama)
    assert (model.model, model.base_url, model.num_ctx) == ("qwen3:14b", "http://host.docker.internal:11434", 32768)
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


def test_openai_compatible_endpoint_uses_chat_completions_and_a_placeholder_key() -> None:
    model = resolve_model("openai:served-model", base_url="http://vllm:8000/v1", context_window=16000, env={})

    assert isinstance(model, ChatOpenAI)
    assert model.use_responses_api is False
    assert model.openai_api_base == "http://vllm:8000/v1"
    assert model.openai_api_key.get_secret_value() == "EMPTY"
    assert model.profile == {"max_input_tokens": 16000}


def test_api_key_file_supplies_the_key(tmp_path: Path) -> None:
    key_file = tmp_path / "key"
    key_file.write_text(KEY + "\n", encoding="utf-8")

    model = resolve_model("openai:served-model", base_url="http://vllm:8000/v1", api_key_file=key_file, env={})

    assert model.openai_api_key.get_secret_value() == KEY
    assert KEY not in repr(model)


def test_a_missing_or_empty_key_file_is_a_usage_error(tmp_path: Path) -> None:
    (tmp_path / "empty").write_text("\n", encoding="utf-8")

    with pytest.raises(UsageError, match="cannot read the API key file"):
        resolve_model("openai:m", base_url="http://h/v1", api_key_file=tmp_path / "absent", env={})
    with pytest.raises(UsageError, match="is empty"):
        resolve_model("openai:m", base_url="http://h/v1", api_key_file=tmp_path / "empty", env={})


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

    with pytest.raises(ModelPreflightError, match="did not answer a tool-call request: NotImplementedError"):
        preflight_model(model)
