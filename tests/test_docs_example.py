"""AC9: the offline example of docs/api.md runs as written, with the scripted model."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from helpers import REPO_ROOT

MARKER = "<!-- example: offline -->"


def offline_example() -> str:
    text = (REPO_ROOT / "docs" / "api.md").read_text(encoding="utf-8")
    match = re.search(re.escape(MARKER) + r"\n```python\n(.*?)\n```", text, re.DOTALL)
    assert match, f"docs/api.md has no python block after {MARKER}"
    return match.group(1)


def test_the_offline_example_of_the_api_docs_runs(tmp_path: Path) -> None:
    script = tmp_path / "example.py"
    script.write_text(offline_example(), encoding="utf-8")

    run = subprocess.run(
        [sys.executable, str(script)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert run.returncode == 0, run.stderr
    lines = run.stdout.splitlines()
    assert lines[0] == str(
        [
            "mmt-rule-generator",
            "mmt-rule-review",
            "snort-rule-generator",
            "snort-to-mmt-rule",
            "suricata-rule-generator",
            "suricata-to-mmt-rule",
        ]
    )
    event_types = [
        line.split(" ")[0]
        for line in lines[1:]
        if line.split(" ")[0]
        in {
            "run_started",
            "skill_loaded",
            "step",
            "command",
            "test_result",
            "question",
            "run_finished",
        }
    ]
    assert event_types[:3] == ["run_started", "question", "command"]
    assert event_types[-1] == "run_finished"
    assert event_types[3:-1] == ["step"] * 10
    assert "COMPLETE 0 ['230.demo.xml']" in lines
    assert "Approve the design?" in run.stdout
    assert "Answer used: yes" in run.stdout


def test_the_api_docs_cover_what_the_issue_asks_for() -> None:
    api = (REPO_ROOT / "docs" / "api.md").read_text(encoding="utf-8")
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")

    for topic in (
        "uv tool install",
        "Container image",
        "anthropic:",
        "ollama:",
        "vLLM",
        "--unattended",
        "--interactive",
        "The container is the sandbox",
    ):
        assert topic in api, f"docs/api.md does not cover {topic}"
    for topic in (
        "uv tool install",
        "docker build -t secrulegen",
        "anthropic:",
        "ollama:",
        "vLLM",
        "--unattended",
        "--interactive",
        "container is the sandbox",
        "docs/api.md",
    ):
        assert topic in readme, f"README.md does not cover {topic}"
