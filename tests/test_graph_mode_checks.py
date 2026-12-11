"""build_graph refuses an unknown mode and a question handler it would never call."""

from __future__ import annotations

from pathlib import Path

import pytest

from secrulegen import UsageError
from secrulegen.graph import build_graph


def test_build_graph_rejects_an_unknown_mode(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="mode 'batch' is not one of"):
        build_graph(checkout=tmp_path, work_dir=tmp_path, mode="batch")  # type: ignore[arg-type]


def test_build_graph_rejects_a_question_handler_in_unattended_mode(
    tmp_path: Path,
) -> None:
    with pytest.raises(
        UsageError, match="on_question is set but the mode is unattended"
    ):
        build_graph(
            checkout=tmp_path,
            work_dir=tmp_path,
            mode="unattended",
            on_question=lambda question: "yes",
        )
