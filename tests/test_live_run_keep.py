"""#69: live_run.sh keeps the files a run added or changed in the checkout, whatever its status."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
from helpers import REPO_ROOT

SCRIPT = REPO_ROOT / "scripts" / "live_run.sh"
NEW_RULE = "rules/230.new.xml"
KEPT = [
    NEW_RULE,
    "check/pcap/230.new.pcap",
    "lab/230.new/gen.py",
    "README",
    "check/expect/230.txt",
    "rules/has space.xml",
]

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


def inner_block() -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    return text.split("<<'INNER'\n", 1)[1].split("\nINNER\n", 1)[0]


def executable(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def git(checkout: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=checkout, check=True, capture_output=True)


def run_inner(tmp_path: Path, *, listed: bool, failing: bool) -> tuple[int, Path, Path]:
    """Run the script's in-container block against a fixture checkout and a stub secrulegen."""
    checkout = tmp_path / "mmt-security"
    (checkout / "rules").mkdir(parents=True)
    (checkout / "rules" / "77.base.xml").write_text("<beginning/>\n", encoding="utf-8")
    (checkout / "README").write_text("stock\n", encoding="utf-8")
    (checkout / ".gitignore").write_text("compile_rule\n", encoding="utf-8")
    git(checkout, "init", "-q")
    git(checkout, "config", "user.email", "test@example.com")
    git(checkout, "config", "user.name", "test")
    git(checkout, "add", ".")
    git(checkout, "commit", "-q", "-m", "stock")
    (checkout / "notes.txt").write_text("untracked before the run\n", encoding="utf-8")
    executable(
        checkout / "compile_rule",
        '#!/bin/sh\necho "error: x"\n' if failing else '#!/bin/sh\n: > "$1"\n',
    )
    result = {
        "status": "NO_REPORT",
        "rules": [str(checkout / NEW_RULE)] if listed else [],
    }
    bin_dir = tmp_path / "bin"
    executable(
        bin_dir / "secrulegen",
        f"""#!/bin/sh
[ "$1" = run ] || exit 0
mkdir -p rules check/pcap check/expect lab/230.new
echo '<beginning/>' > {NEW_RULE}
echo '<beginning/>' > 'rules/has space.xml'
echo pcap > check/pcap/230.new.pcap
echo 'print(1)' > lab/230.new/gen.py
echo changed >> README
echo 1 > check/expect/230.txt
git add check/expect/230.txt && git commit -q -m run
echo '{json.dumps(result)}'
""",
    )
    out = tmp_path / "out"
    out.mkdir()
    env = {
        **os.environ,
        "SECRULEGEN_CHECKOUT": str(checkout),
        "LIVE_OUT_DIR": str(out),
        "LIVE_MODEL": "anthropic:x",
        "LIVE_INPUT": "x",
        "LIVE_SKILL": "mmt-rule-generator",
        "LIVE_SOCKET": "0",
        "LIVE_WORK": str(out / "work"),
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
    }
    proc = subprocess.run(
        ["bash", "-s"],
        input=inner_block(),
        text=True,
        env=env,
        capture_output=True,
        cwd=tmp_path,
        check=False,
    )
    return proc.returncode, out, checkout


def test_a_run_without_a_report_keeps_its_files(tmp_path: Path) -> None:
    code, out, _ = run_inner(tmp_path, listed=False, failing=False)

    assert code == 0
    for rel in KEPT:
        assert (out / "checkout-changes" / rel).is_file(), rel
    assert (out / "checkout-changes" / "README").read_text(
        encoding="utf-8"
    ) == "stock\nchanged\n"
    assert not (out / "checkout-changes" / "rules" / "77.base.xml").exists()
    assert not (
        out / "checkout-changes" / "notes.txt"
    ).exists()  # untracked before the run, not changed by it
    assert sorted(
        (out / "checkout-changes.txt").read_text(encoding="utf-8").splitlines()
    ) == sorted(KEPT)
    assert (out / "compile.txt").read_text(encoding="utf-8") == ""
    unlisted = (out / "compile-unlisted.txt").read_text(encoding="utf-8").splitlines()
    assert sorted(unlisted) == [
        "0 PASS rules/230.new.xml",
        "0 PASS rules/has space.xml",
    ]


def test_a_listed_rule_is_compiled_once_as_listed(tmp_path: Path) -> None:
    code, out, checkout = run_inner(tmp_path, listed=True, failing=False)

    assert code == 0
    assert (out / "compile.txt").read_text(
        encoding="utf-8"
    ) == f"0 PASS {checkout / NEW_RULE}\n"
    assert (out / "compile-unlisted.txt").read_text(
        encoding="utf-8"
    ) == "0 PASS rules/has space.xml\n"
    assert (out / "rules" / "230.new.xml").is_file()


def test_a_failing_unlisted_rule_does_not_change_the_exit_code(tmp_path: Path) -> None:
    code, out, _ = run_inner(tmp_path, listed=False, failing=True)

    assert code == 0
    assert "0 FAIL rules/230.new.xml" in (out / "compile-unlisted.txt").read_text(
        encoding="utf-8"
    )
    assert (out / "checkout-changes" / "rules" / "230.new.xml.compile.log").is_file()


def test_a_failing_listed_rule_exits_4(tmp_path: Path) -> None:
    code, out, checkout = run_inner(tmp_path, listed=True, failing=True)

    assert code == 4
    assert (out / "compile.txt").read_text(
        encoding="utf-8"
    ) == f"0 FAIL {checkout / NEW_RULE}\n"
    assert (out / "rules" / "230.new.xml.compile.log").is_file()


def test_exit_codes_and_header_describe_the_kept_files() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    header = text.split("set -euo pipefail", 1)[0]

    assert (
        'case "$status" in COMPLETE|PARTIAL|BLOCKED|WONT_FIX) exit 0;; *) exit 3;; esac'
        in text
    )
    assert "3 the run ended without a final report" in header
    for name in ("checkout-changes/", "checkout-changes.txt", "compile-unlisted.txt"):
        assert name in header
    assert "## Files the run added or changed in the checkout" in text
    assert "## Rule files the run did not list" in text
    assert "LIVE_OUT_DIR" not in text.split("<<'INNER'", 1)[0]
    docs = (REPO_ROOT / "docs" / "live-runs.md").read_text(encoding="utf-8")
    assert "checkout-changes/" in docs


def files_list_block() -> str:
    """The part of the outer summary.md code that lists the kept files (no docker needed)."""
    text = SCRIPT.read_text(encoding="utf-8").split("\nINNER\n", 1)[1]
    start = text.index("  kept=0\n")
    end_marker = '[ "$kept" = 1 ] || echo "None."\n'
    return text[start : text.index(end_marker, start) + len(end_marker)]


def summary_files(out: Path) -> list[str]:
    proc = subprocess.run(
        ["bash", "-c", files_list_block()],
        text=True,
        env={**os.environ, "OUT": str(out)},
        capture_output=True,
        check=True,
    )
    return proc.stdout.splitlines()


@pytest.mark.parametrize("listed", [False, True])
def test_summary_files_list_agrees_with_compile_unlisted(
    tmp_path: Path, listed: bool
) -> None:
    _, out, _ = run_inner(tmp_path, listed=listed, failing=False)

    lines = summary_files(out)

    expected = [r for r in KEPT if not (listed and r == NEW_RULE)]
    assert sorted(lines) == sorted(f"- `checkout-changes/{r}`" for r in expected)


def test_summary_hides_only_rules_the_inner_block_judged_listed(tmp_path: Path) -> None:
    # result.json may list a copy outside the checkout: compile.txt then ends with
    # "/rules/x.xml" while the inner block still compiled the kept file as unlisted.
    out = tmp_path / "out"
    out.mkdir()
    (out / "checkout-changes.txt").write_text(
        "rules/x.xml\nrules/y.xml\nrules/sub/z.xml\nREADME\n", encoding="utf-8"
    )
    (out / "compile.txt").write_text(
        "0 PASS /work/rules/x.xml\n0 PASS /chk/rules/y.xml\n0 PASS /chk/README\n",
        encoding="utf-8",
    )
    (out / "compile-unlisted.txt").write_text("0 PASS rules/x.xml\n", encoding="utf-8")

    assert summary_files(out) == [
        "- `checkout-changes/rules/x.xml`",
        "- `checkout-changes/rules/sub/z.xml`",
        "- `checkout-changes/README`",
    ]


def test_summary_lists_everything_without_compile_unlisted(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / "checkout-changes.txt").write_text("rules/x.xml\n", encoding="utf-8")

    assert summary_files(out) == ["- `checkout-changes/rules/x.xml`"]
