"""#58: dump_trace.py replays model-issued file writes under OUT_DIR only, never outside it."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from helpers import REPO_ROOT

DUMP_TRACE = (
    REPO_ROOT / "examples" / "2026-11-30-secrulegen-local-model-vllm" / "dump_trace.py"
)

spec = importlib.util.spec_from_file_location("dump_trace", DUMP_TRACE)
assert spec is not None and spec.loader is not None
dump_trace = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dump_trace)


def test_contained_roots_paths_inside_base_and_rejects_escapes(tmp_path: Path) -> None:
    base = (tmp_path / "out" / "files").resolve()

    assert dump_trace._contained(base, "rules/230.xml") == base / "rules" / "230.xml"
    assert dump_trace._contained(base, "/rules/230.xml") == base / "rules" / "230.xml"
    for escaping in (
        "..",
        "/..",
        "../../evil.txt",
        "/../../../../etc/passwd",
        "a/../../b",
    ):
        assert dump_trace._contained(base, escaping) is None, escaping


def test_replay_write_of_a_traversal_path_writes_nothing_outside_out_dir(
    tmp_path: Path,
) -> None:
    out = tmp_path / "out"
    out.mkdir()
    files = {
        "rules/230.xml": "<rule/>",
        "/abs/kept.txt": "kept",  # an absolute model path is rooted under files/
        "/../../../../etc/evil": "evil",  # a hostile checkpoint path must not be written
        "../../escape.txt": "evil",
    }

    skipped = dump_trace.write_replayed_files(str(out), files)

    assert sorted(skipped) == ["../../escape.txt", "/../../../../etc/evil"]
    assert (out / "files" / "rules" / "230.xml").read_text(
        encoding="utf-8"
    ) == "<rule/>"
    assert (out / "files" / "abs" / "kept.txt").read_text(encoding="utf-8") == "kept"
    for written in tmp_path.rglob("*"):
        if written.is_file():
            assert written.is_relative_to((out / "files").resolve()), written


def test_replay_write_through_a_symlink_inside_files_is_skipped(tmp_path: Path) -> None:
    out = tmp_path / "out"
    outside = tmp_path / "outside"
    outside.mkdir()
    (out / "files").mkdir(parents=True)
    (out / "files" / "link").symlink_to(outside)

    skipped = dump_trace.write_replayed_files(str(out), {"link/evil.txt": "evil"})

    assert skipped == ["link/evil.txt"]
    assert list(outside.iterdir()) == []
