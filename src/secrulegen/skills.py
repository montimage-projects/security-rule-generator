"""Skill discovery. The SKILL.md folders are read as they are; nothing is copied or rewritten."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

import yaml

from .errors import UsageError

SKILLS_DIR_ENV = "SECRULEGEN_SKILLS_DIR"
CONTAINER_SKILLS_DIR = Path("/skills")
# libyaml's loader when PyYAML was built with it; the pure-Python loader otherwise.
_FAST_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_SOURCE_ROOT = Path(__file__).resolve().parents[2]
_PACKAGED_SKILLS_DIR = Path(__file__).resolve().parent / "_skills"

_STEP_HEADING = re.compile(r"^#{2,3} Step (\d+) — (.+?)\s*$", re.MULTILINE)
_ANY_HEADING = re.compile(r"^#{1,3} ", re.MULTILINE)
_REFERENCE = re.compile(r"references/([\w.-]+\.md)")
_SCRIPT = re.compile(r"(?:\$\{?(?:S|MRG|SRG)\}?|scripts)/([\w.-]+\.(?:sh|py))")


@dataclass(frozen=True)
class SkillStep:
    """One `Step N — name` section of a SKILL.md and the files that section names."""

    number: int
    name: str
    references: tuple[str, ...] = ()
    scripts: tuple[str, ...] = ()


@dataclass(frozen=True)
class SkillInfo:
    """A skill folder: frontmatter `name`, `metadata.version` and `description`."""

    name: str
    version: str
    description: str
    path: Path
    steps: tuple[SkillStep, ...] = ()

    def to_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "path": str(self.path),
        }


def _has_skills(directory: Path) -> bool:
    return directory.is_dir() and any(directory.glob("*/SKILL.md"))


def resolve_skills_dir(
    explicit: str | os.PathLike[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Return the skills directory.

    Order: `explicit`, `$SECRULEGEN_SKILLS_DIR`, `/skills` (the container image),
    the source checkout's `skills/`, then the copy packaged in the wheel.
    """
    environ = os.environ if env is None else env
    for label, value in (("skills_dir", explicit), (SKILLS_DIR_ENV, environ.get(SKILLS_DIR_ENV))):
        if value:
            chosen = Path(value).expanduser()
            if not _has_skills(chosen):
                raise UsageError(
                    f"{label}={chosen} holds no skill folder (no */SKILL.md)",
                    hint="point it at a directory whose subfolders each hold a SKILL.md",
                )
            return Path(os.path.realpath(chosen))
    candidates = [CONTAINER_SKILLS_DIR, _PACKAGED_SKILLS_DIR]
    if (_SOURCE_ROOT / "pyproject.toml").is_file():
        candidates.insert(1, _SOURCE_ROOT / "skills")
    for candidate in candidates:
        if _has_skills(candidate):
            return Path(os.path.realpath(candidate))
    raise UsageError(
        "no skills directory found",
        hint=f"pass --skills DIR (skills_dir=) or set {SKILLS_DIR_ENV}",
    )


def skill_sources(skills_dir: Path, extra_skills: Iterable[str | os.PathLike[str]] = ()) -> list[Path]:
    """Return the real paths of every directory that holds skill folders.

    An `extra_skills` entry is either a directory of skill folders or one skill folder.
    One skill folder is loaded through its parent directory, as deepagents loads skills
    per source directory.
    """
    sources = [Path(os.path.realpath(skills_dir))]
    for entry in extra_skills:
        folder = Path(entry).expanduser()
        if (folder / "SKILL.md").is_file():
            source = Path(os.path.realpath(folder)).parent
        elif _has_skills(folder):
            source = Path(os.path.realpath(folder))
        else:
            raise UsageError(
                f"extra skills folder {folder} holds no SKILL.md",
                hint="pass a skill folder (with SKILL.md) or a directory of skill folders",
            )
        if source not in sources:
            sources.append(source)
    return sources


def parse_steps(text: str) -> tuple[SkillStep, ...]:
    """Read the `Step N — name` headings of a SKILL.md and the references and scripts each names."""
    steps: list[SkillStep] = []
    for match in _STEP_HEADING.finditer(text):
        following = _ANY_HEADING.search(text, match.end())
        body = text[match.end() : following.start() if following else len(text)]
        steps.append(
            SkillStep(
                number=int(match.group(1)),
                name=match.group(2),
                references=tuple(dict.fromkeys(_REFERENCE.findall(body))),
                scripts=tuple(dict.fromkeys(_SCRIPT.findall(body))),
            )
        )
    return tuple(steps)


def load_skill(folder: Path) -> SkillInfo:
    """Parse one skill folder. The frontmatter `name` must equal the folder name."""
    skill_md = folder / "SKILL.md"
    text = skill_md.read_text(encoding="utf-8")
    parts = text.split("---", 2)
    if len(parts) < 3 or parts[0].strip():
        raise UsageError(f"{skill_md} has no YAML frontmatter", hint="start the file with a '---' block")
    try:
        try:
            meta = yaml.load(parts[1], Loader=_FAST_LOADER)
        except yaml.YAMLError:
            # Re-read with the pure-Python loader so an error reads exactly as yaml.safe_load words it.
            meta = yaml.safe_load(parts[1])
    except yaml.YAMLError as exc:
        raise UsageError(f"{skill_md} frontmatter is not valid YAML: {exc}") from exc
    if not isinstance(meta, dict) or not meta.get("name") or not meta.get("description"):
        raise UsageError(f"{skill_md} frontmatter needs 'name' and 'description'")
    if meta["name"] != folder.name:
        raise UsageError(
            f"{skill_md} declares name '{meta['name']}' but its folder is '{folder.name}'",
            hint="rename the folder or the skill so they match",
        )
    metadata = meta.get("metadata")
    version = str(metadata["version"]) if isinstance(metadata, dict) and "version" in metadata else ""
    return SkillInfo(
        name=str(meta["name"]),
        version=version,
        description=str(meta["description"]),
        path=folder,
        steps=parse_steps(parts[2]),
    )


def discover_skills(sources: Iterable[Path]) -> list[SkillInfo]:
    """List the skills of every source directory. A later source wins on a name clash."""
    found: dict[str, SkillInfo] = {}
    for source in sources:
        for skill_md in sorted(source.glob("*/SKILL.md")):
            info = load_skill(skill_md.parent)
            found[info.name] = info
    return sorted(found.values(), key=lambda info: info.name)
