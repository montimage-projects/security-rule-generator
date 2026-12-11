"""Shared fixtures: a scripted model, a temporary skills directory and checkout. No test reaches a network."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import pytest
from helpers import write_skill
from langchain_core.messages import AIMessage

from secrulegen import RuleAgent
from secrulegen.testing import scripted_model


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith("SECRULEGEN_") or name in {
            "OLLAMA_HOST",
            "TAVILY_API_KEY",
            "CYBERLAB_DIR",
            "MMT_DPI_DIR",
        }:
            monkeypatch.delenv(name)


@pytest.fixture(autouse=True)
def no_docker_daemon(monkeypatch: pytest.MonkeyPatch) -> None:
    """The runner's docker check never reaches the host's daemon in a test."""
    monkeypatch.setattr("secrulegen.verify.docker_reachable", lambda: False)


@pytest.fixture
def skills_dir(tmp_path: Path) -> Path:
    root = tmp_path / "skills"
    write_skill(root / "demo-skill")
    return root.resolve()


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    path = tmp_path / "checkout"
    path.mkdir()
    return path.resolve()


@pytest.fixture
def work_dir(tmp_path: Path) -> Path:
    return (tmp_path / "work").resolve()


@pytest.fixture
def make_agent(
    skills_dir: Path, checkout: Path, work_dir: Path
) -> Iterable[Callable[..., RuleAgent]]:
    agents: list[RuleAgent] = []

    def factory(script: Iterable[AIMessage], **options: Any) -> RuleAgent:
        settings: dict[str, Any] = {
            "checkout": checkout,
            "work_dir": work_dir,
            "skills_dir": skills_dir,
        }
        settings.update(options)
        agent = RuleAgent(scripted_model(script), **settings)
        agents.append(agent)
        return agent

    yield factory
    for agent in agents:
        agent.close()
