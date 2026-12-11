"""docker_reachable, with the docker CLI faked at shutil and subprocess.

tests/conftest.py stubs verify.docker_reachable for every test, so these tests call the
real function, bound at import time before that fixture runs.
"""

from __future__ import annotations

import subprocess
from typing import Any

import pytest

from secrulegen import verify
from secrulegen.verify import docker_reachable as real_docker_reachable


def test_docker_unreachable_when_the_cli_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(verify.shutil, "which", lambda name: None)

    assert real_docker_reachable() is False


def test_docker_unreachable_when_docker_info_cannot_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd="docker info", timeout=20)

    monkeypatch.setattr(verify.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(verify.subprocess, "run", run)

    assert real_docker_reachable() is False


@pytest.mark.parametrize(("returncode", "expected"), [(0, True), (1, False)])
def test_docker_reachable_follows_the_docker_info_exit_code(
    monkeypatch: pytest.MonkeyPatch, returncode: int, expected: bool
) -> None:
    seen: list[list[str]] = []

    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.append(cmd)
        return subprocess.CompletedProcess(
            cmd, returncode, stdout="29.0.2\n", stderr=""
        )

    monkeypatch.setattr(verify.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(verify.subprocess, "run", run)

    assert real_docker_reachable() is expected
    assert seen == [["docker", "info", "--format", "{{.ServerVersion}}"]]
