"""Amendment B6: an installed wheel carries the skills and lists them with no checkout."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
from helpers import REPO_ROOT


def run(command: list[str], cwd: Path, env: dict[str, str]) -> str:
    done = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout


@pytest.mark.slow
def test_a_wheel_installed_in_a_clean_venv_lists_the_six_skills(tmp_path: Path) -> None:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("SECRULEGEN_", "VIRTUAL_ENV", "UV_"))
    }
    dist, venv, elsewhere = tmp_path / "dist", tmp_path / "venv", tmp_path / "elsewhere"
    elsewhere.mkdir()
    run(
        ["uv", "build", "--wheel", "--out-dir", str(dist), str(REPO_ROOT)],
        REPO_ROOT,
        env,
    )
    (wheel,) = dist.glob("secrulegen-*.whl")
    run(["uv", "venv", str(venv)], elsewhere, env)
    run(
        ["uv", "pip", "install", "--python", str(venv / "bin" / "python"), str(wheel)],
        elsewhere,
        env,
    )

    listed = json.loads(
        run([str(venv / "bin" / "secrulegen"), "list", "--json"], elsewhere, env)
    )

    assert [skill["name"] for skill in listed] == [
        "mmt-rule-generator",
        "mmt-rule-review",
        "snort-rule-generator",
        "snort-to-mmt-rule",
        "suricata-rule-generator",
        "suricata-to-mmt-rule",
    ]
    packaged = Path(listed[0]["path"])
    assert packaged.is_relative_to(venv.resolve())
    assert packaged.parent.name == "_skills"
    assert os.access(packaged / "scripts" / "test_rule.sh", os.X_OK)
