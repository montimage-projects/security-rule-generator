"""Edge cases of skill loading and the plain-text skill list that no other test reaches."""

from __future__ import annotations

from pathlib import Path

import pytest

from secrulegen import UsageError
from secrulegen.cli import main
from secrulegen.skills import load_skill


def _skill(root: Path, folder: str, text: str) -> Path:
    path = root / folder
    path.mkdir(parents=True)
    (path / "SKILL.md").write_text(text, encoding="utf-8")
    return path


def test_load_skill_rejects_a_file_without_frontmatter(tmp_path: Path) -> None:
    folder = _skill(tmp_path, "plain", "# Just a heading\n\nNo frontmatter here.\n")

    with pytest.raises(UsageError, match="has no YAML frontmatter"):
        load_skill(folder)


def test_load_skill_rejects_frontmatter_that_is_not_yaml(tmp_path: Path) -> None:
    folder = _skill(tmp_path, "broken", "---\nname: [broken\n---\nbody\n")

    with pytest.raises(UsageError, match="frontmatter is not valid YAML"):
        load_skill(folder)


def test_load_skill_requires_a_description(tmp_path: Path) -> None:
    folder = _skill(tmp_path, "nodesc", "---\nname: nodesc\n---\nbody\n")

    with pytest.raises(UsageError, match="needs 'name' and 'description'"):
        load_skill(folder)


def test_load_skill_leaves_the_version_empty_without_metadata(tmp_path: Path) -> None:
    folder = _skill(tmp_path, "bare", "---\nname: bare\ndescription: d\n---\nbody\n")

    assert load_skill(folder).version == ""


def test_list_prints_one_aligned_row_per_skill(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _skill(
        tmp_path,
        "a",
        "---\nname: a\ndescription: first skill\nmetadata:\n  version: 1.2.3\n---\n",
    )
    _skill(
        tmp_path,
        "long-name",
        "---\nname: long-name\ndescription: second skill\nmetadata:\n  version: 10.0.0\n---\n",
    )

    code = main(["list", "--skills", str(tmp_path)])

    assert code == 0
    assert capsys.readouterr().out.splitlines() == [
        "a          1.2.3     first skill",
        "long-name  10.0.0    second skill",
    ]
