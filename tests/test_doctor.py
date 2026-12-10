"""AC6: doctor reports each missing dependency with a fix hint and a non-zero exit code."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest
from helpers import REAL_SKILLS

from secrulegen import doctor_exit_code
from secrulegen.cli import main
from secrulegen.doctor import run_doctor

ALL_CHECKS = [
    "skills",
    "mmt-security checkout",
    "engine binaries",
    "MMT-DPI",
    "python3",
    "xmllint",
    "docker",
    "cyberlab",
    "gh",
    "tshark",
    "valgrind",
]


def completed(
    command: Sequence[str], code: int, out: str = "", err: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(command, code, out, err)


def failing_run(command: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return completed(command, 1, err="Cannot connect to the Docker daemon")


def working_run(command: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return completed(command, 0, out="29.0.2\n")


@pytest.fixture(autouse=True)
def outside_a_container(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The mount check runs only inside a container; the tests must not depend on where they run."""
    monkeypatch.setattr("secrulegen.doctor._DOCKERENV", tmp_path / "no-dockerenv")


@pytest.fixture
def full_checkout(tmp_path: Path) -> Path:
    """A directory shaped like a built mmt-security checkout, with cyberlab next to it."""
    repo = tmp_path / "mmt-security"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "main_gen_plugin.c").write_text("", encoding="utf-8")
    for name in ("compile_rule", "mmt_sec_standalone", "rule_info"):
        (repo / name).write_text("#!/bin/sh\n", encoding="utf-8")
        (repo / name).chmod(0o755)
    entry = tmp_path / "cyberlab" / "skills" / "cyberlab" / "scripts" / "cyberlab"
    entry.parent.mkdir(parents=True)
    entry.write_text("#!/bin/sh\n", encoding="utf-8")
    entry.chmod(0o755)
    (tmp_path / "dpi" / "include").mkdir(parents=True)
    (tmp_path / "dpi" / "include" / "mmt_core.h").write_text("", encoding="utf-8")
    return repo


def test_every_missing_dependency_has_a_hint_and_the_exit_code_is_non_zero(
    tmp_path: Path,
) -> None:
    checks = run_doctor(
        checkout=tmp_path,
        skills_dir=tmp_path / "no-skills",
        env={"MMT_DPI_DIR": str(tmp_path / "no-dpi")},
        which=lambda name: None,
        run=failing_run,
    )

    missing = {check.name: check for check in checks if not check.ok}
    assert sorted(missing) == sorted(set(ALL_CHECKS) - {"engine binaries"})
    assert all(check.hint for check in missing.values())
    assert {
        name: missing[name].level for name in ("skills", "MMT-DPI", "docker", "gh")
    } == {
        "skills": "required",
        "MMT-DPI": "required",
        "docker": "degraded",
        "gh": "optional",
    }
    assert doctor_exit_code(checks) == 1


def test_a_complete_environment_passes_with_exit_code_zero(
    full_checkout: Path, tmp_path: Path
) -> None:
    checks = run_doctor(
        checkout=full_checkout,
        skills_dir=REAL_SKILLS,
        env={"MMT_DPI_DIR": str(tmp_path / "dpi")},
        which=lambda name: None if name == "asm" else f"/usr/bin/{name}",
        run=working_run,
    )

    assert [check.name for check in checks] == ALL_CHECKS
    assert all(check.ok for check in checks)
    assert next(c.detail for c in checks if c.name == "cyberlab").startswith(
        "local checkout: "
    )
    assert doctor_exit_code(checks) == 0


def test_missing_engine_binaries_are_reported_with_the_make_command(
    full_checkout: Path, tmp_path: Path
) -> None:
    (full_checkout / "rule_info").unlink()

    checks = run_doctor(
        checkout=full_checkout,
        skills_dir=REAL_SKILLS,
        env={"MMT_DPI_DIR": str(tmp_path / "dpi")},
        which=lambda name: f"/usr/bin/{name}",
        run=working_run,
    )

    binaries = next(c for c in checks if c.name == "engine binaries")
    assert (binaries.ok, binaries.level) == (False, "required")
    assert "rule_info" in binaries.detail
    assert "make compile_rule standalone rule_info" in binaries.hint


def test_without_docker_the_run_is_degraded_not_broken(
    full_checkout: Path, tmp_path: Path
) -> None:
    checks = run_doctor(
        checkout=full_checkout,
        skills_dir=REAL_SKILLS,
        env={
            "MMT_DPI_DIR": str(tmp_path / "dpi"),
            "DOCKER_HOST": "unix://" + str(tmp_path / "absent.sock"),
        },
        which=lambda name: None if name == "asm" else f"/usr/bin/{name}",
        run=failing_run,
    )

    docker = next(c for c in checks if c.name == "docker")
    assert (docker.ok, docker.level) == (False, "degraded")
    assert "at most PARTIAL" in docker.detail
    assert doctor_exit_code(checks) == 2


def test_permission_denied_on_a_mounted_socket_is_a_failure(
    full_checkout: Path, tmp_path: Path
) -> None:
    def denied(command: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return completed(
            command,
            1,
            err="permission denied while trying to connect to the Docker daemon socket",
        )

    checks = run_doctor(
        checkout=full_checkout,
        skills_dir=REAL_SKILLS,
        env={"MMT_DPI_DIR": str(tmp_path / "dpi")},
        which=lambda name: None if name == "asm" else f"/usr/bin/{name}",
        run=denied,
    )

    docker = next(c for c in checks if c.name == "docker")
    assert (docker.ok, docker.level) == (False, "required")
    assert "--group-add" in docker.hint
    assert doctor_exit_code(checks) == 1


def test_differing_host_and_container_paths_are_reported(
    full_checkout: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dockerenv = tmp_path / ".dockerenv"
    dockerenv.write_text("", encoding="utf-8")
    monkeypatch.setattr("secrulegen.doctor._DOCKERENV", dockerenv)
    mounts = [
        {
            "Type": "bind",
            "Source": "/host/elsewhere",
            "Destination": str(full_checkout),
        },
        {
            "Type": "bind",
            "Source": str(tmp_path / "cyberlab"),
            "Destination": str(tmp_path / "cyberlab"),
        },
    ]

    def run(command: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return completed(
            command,
            0,
            out=json.dumps(mounts) if command[1] == "inspect" else "29.0.2\n",
        )

    checks = run_doctor(
        checkout=full_checkout,
        skills_dir=REAL_SKILLS,
        env={"MMT_DPI_DIR": str(tmp_path / "dpi"), "HOSTNAME": "abc123"},
        which=lambda name: None if name == "asm" else f"/usr/bin/{name}",
        run=run,
    )

    paths = next(c for c in checks if c.name == "docker mount paths")
    assert (paths.ok, paths.level) == (False, "degraded")
    assert paths.detail == f"/host/elsewhere is mounted at {full_checkout}"
    assert "-v /abs/dir:/abs/dir" in paths.hint


def test_cli_doctor_prints_each_hint_and_exits_non_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MMT_DPI_DIR", str(tmp_path / "no-dpi"))

    code = main(["doctor", "--checkout", str(tmp_path), "--skills", str(REAL_SKILLS)])

    output = capsys.readouterr().out
    assert code == 1
    assert "MISSING            mmt-security checkout" in output
    assert "hint: clone https://github.com/Montimage/mmt-security" in output
    assert "MISSING            MMT-DPI" in output
    assert "hint: install MMT-DPI" in output


def test_cli_doctor_json_carries_the_checks_and_the_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(
        ["doctor", "--json", "--checkout", str(tmp_path), "--skills", str(REAL_SKILLS)]
    )

    document = json.loads(capsys.readouterr().out)
    assert document["exit_code"] == code == 1
    assert set(document["checks"][0]) == {"name", "ok", "level", "detail", "hint"}
