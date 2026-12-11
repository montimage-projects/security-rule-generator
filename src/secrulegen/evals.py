"""Evaluation across models: run each skill's evals/evals.json and write a per-model results table."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .agent import RuleAgent
from .errors import UsageError
from .result import SKILL_STATUSES
from .skills import discover_skills, resolve_skills_dir, skill_sources

SKIP_NEGATIVE = "skipped: negative trigger, not applicable to a forced-skill runner"
SKIP_FIXTURE = "skipped: fixture described, not provided"

_PLACEHOLDER = re.compile(r"<[^<>\n]+>")
_STATUS_WORD = re.compile(r"\b(" + "|".join(SKILL_STATUSES) + r")\b")
_NEGATED = re.compile(r"\b(?:not|never)\b[^.;]{0,20}$")
_ENGINE_BINARIES = ("compile_rule", "mmt_sec_standalone", "rule_info")
_EXPECT_ID_FIELD = 4

AgentFactory = Callable[[str, Path, Path], RuleAgent]
"""Builds the agent of one run from (model, sandbox checkout, work dir)."""


@dataclass(frozen=True)
class EvalCase:
    """One entry of a skill's evals.json, classified. `skip_reason` is None for a runnable case."""

    skill: str
    id: str
    kind: str
    name: str
    prompt: str
    input: str
    skip_reason: str | None
    expected_statuses: tuple[str, ...]
    ground_truth: dict[str, Any] | None = None
    fixtures: dict[str, str] = field(default_factory=dict)
    expectations: tuple[str, ...] = ()


@dataclass(frozen=True)
class EvalOutcome:
    """The graded result of one case with one model."""

    skill: str
    case_id: str
    name: str
    kind: str
    model: str
    verdict: str
    detail: str
    status: str | None = None
    report_path: str | None = None
    test_results: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    expectations_not_graded: int = 0


@dataclass(frozen=True)
class EvalReport:
    """All outcomes of an eval run and the two files written."""

    models: list[str]
    outcomes: list[EvalOutcome]
    markdown_path: Path
    json_path: Path

    @property
    def failed(self) -> int:
        return sum(1 for outcome in self.outcomes if outcome.verdict == "fail")


def _fixtures(raw: dict[str, Any], fixtures_dir: Path) -> dict[str, str] | None:
    """The case's input files, or None when one is only described in prose."""
    files: dict[str, str] = {}
    for entry in raw.get("files") or []:
        provided = fixtures_dir / entry["path"]
        if provided.is_file():
            files[entry["path"]] = provided.read_text(encoding="utf-8")
            continue
        try:
            json.loads(entry["content"])
        except ValueError:
            return None
        files[entry["path"]] = entry["content"]
    return files


def load_cases(skill_dir: Path) -> list[EvalCase]:
    """Read `<skill>/evals/evals.json` and classify every case."""
    path = skill_dir / "evals" / "evals.json"
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise UsageError(
            f"{path} does not exist", hint="the skill has no evals to run"
        ) from exc
    skill = skill_dir.name
    command = f"/{skill}"
    cases = []
    for raw in document["evals"]:
        prompt = raw["prompt"]
        case_id = str(raw["id"])
        fixtures = _fixtures(raw, skill_dir / "evals" / "fixtures" / case_id)
        if raw.get("kind") == "negative-trigger" or not prompt.startswith(command):
            skip: str | None = SKIP_NEGATIVE
        elif fixtures is None or (
            _PLACEHOLDER.search(prompt)
            and not (skill_dir / "evals" / "fixtures" / case_id).is_dir()
        ):
            skip = SKIP_FIXTURE
        else:
            skip = None
        expected = raw.get("expected_output", "")
        # "does not claim COMPLETE" names a status the run must not end with.
        named = tuple(
            dict.fromkeys(
                m.group(1)
                for m in _STATUS_WORD.finditer(expected)
                if not _NEGATED.search(expected[: m.start()])
            )
        )
        cases.append(
            EvalCase(
                skill=skill,
                id=case_id,
                kind=raw.get("kind", ""),
                name=raw.get("name", ""),
                prompt=prompt,
                input=prompt[len(command) :].strip()
                if prompt.startswith(command)
                else "",
                skip_reason=skip,
                # A case that names no status: a happy path must end COMPLETE, any other case
                # only has to reach a final report.
                expected_statuses=named
                or (
                    ("COMPLETE",) if raw.get("kind") == "happy-path" else SKILL_STATUSES
                ),
                ground_truth=raw.get("ground_truth"),
                fixtures=fixtures or {},
                expectations=tuple(raw.get("expectations", ())),
            )
        )
    return cases


def _git(checkout: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(checkout), *args], capture_output=True, text=True, check=False
    )


def _inside(root: Path, relative: str) -> Path:
    target = (root / relative).resolve()
    if not target.is_relative_to(root.resolve()):
        raise UsageError(f"eval path '{relative}' leaves the sandbox checkout")
    return target


def remove_ground_truth(
    sandbox: Path, ground_truth: dict[str, Any] | None
) -> list[str]:
    """Remove the rule a case asks to regenerate: its XML, compiled .so, test copies and expect lines."""
    if not ground_truth or "rule" not in ground_truth:
        return []
    removed: list[str] = []
    rule = _inside(sandbox, ground_truth["rule"])
    for path in (
        rule,
        rule.with_suffix(".so"),
        *sorted(sandbox.glob(f"test/**/{rule.name}")),
    ):
        if path.is_file():
            path.unlink()
            removed.append(str(path.relative_to(sandbox.resolve())))
    rule_id = str(ground_truth.get("id", ""))
    for expect in sorted(sandbox.glob("check/expect/*.csv")):
        lines = expect.read_text(encoding="utf-8", errors="replace").splitlines(
            keepends=True
        )
        kept = [
            line
            for line in lines
            if line.split(",", _EXPECT_ID_FIELD + 1)[
                _EXPECT_ID_FIELD : _EXPECT_ID_FIELD + 1
            ]
            != [rule_id]
        ]
        if len(kept) != len(lines):
            expect.write_text("".join(kept), encoding="utf-8")
            removed.append(
                f"{expect.relative_to(sandbox)}: {len(lines) - len(kept)} line(s) of rule {rule_id}"
            )
    return removed


@contextmanager
def sandbox_checkout(
    checkout: Path, destination: Path, commit: str | None
) -> Iterator[Path]:
    """A fresh copy of the checkout, removed afterwards: a git worktree at `commit`, else a directory copy."""
    if commit is not None:
        added = _git(checkout, "worktree", "add", "--detach", str(destination), commit)
        if added.returncode != 0:
            raise UsageError(f"cannot create the eval sandbox: {added.stderr.strip()}")
        # Build products are untracked, so a worktree does not carry them.
        for name in _ENGINE_BINARIES:
            if (checkout / name).is_file():
                shutil.copy2(checkout / name, destination / name)
    else:
        shutil.copytree(checkout, destination, symlinks=True)
    try:
        yield destination
    finally:
        if commit is not None:
            _git(checkout, "worktree", "remove", "--force", str(destination))
        shutil.rmtree(destination, ignore_errors=True)


def _fixed_commit(checkout: Path) -> str | None:
    top = _git(checkout, "rev-parse", "--show-toplevel")
    if top.returncode != 0 or Path(top.stdout.strip()).resolve() != checkout.resolve():
        return None
    head = _git(checkout, "rev-parse", "HEAD")
    return head.stdout.strip() if head.returncode == 0 else None


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", text).strip("-")


def _run_case(
    case: EvalCase, model: str, agent: RuleAgent, removed: list[str]
) -> EvalOutcome:
    test_results: list[str] = []
    with agent:
        for event in agent.stream(case.skill, case.input):
            if event.type == "test_result" and event.data["check"] == "RESULT":
                test_results.append(f"RESULT {event.data['status']}")
        result = agent.result
    if result.status not in SKILL_STATUSES:
        verdict, detail = "fail", f"{result.status}: {result.reason}"
    elif result.status in case.expected_statuses:
        verdict, detail = "pass", result.status
    else:
        verdict, detail = (
            "fail",
            f"{result.status}, expected {' or '.join(case.expected_statuses)}",
        )
    return EvalOutcome(
        skill=case.skill,
        case_id=case.id,
        name=case.name,
        kind=case.kind,
        model=model,
        verdict=verdict,
        detail=detail,
        status=result.status,
        report_path=result.report_path,
        test_results=test_results,
        removed=removed,
        expectations_not_graded=len(case.expectations),
    )


def _markdown(models: Sequence[str], outcomes: Sequence[EvalOutcome]) -> str:
    lines = [
        "# Eval results",
        "",
        (
            "A case passes when the run wrote a report whose status is one the case's `expected_output` names "
            "(COMPLETE for a happy-path case that names none). The prose expectations of each case are "
            "recorded in `results.json` and are not auto-graded."
        ),
        "",
        "| Skill | Case | Kind | " + " | ".join(models) + " |",
        "|---|---|---|" + "---|" * len(models),
    ]
    cases = dict.fromkeys((o.skill, o.case_id, o.name, o.kind) for o in outcomes)
    cell = {(o.skill, o.case_id, o.model): o for o in outcomes}
    for skill, case_id, name, kind in cases:
        row = []
        for model in models:
            outcome = cell[(skill, case_id, model)]
            row.append(
                outcome.detail
                if outcome.verdict == "skipped"
                else f"{outcome.verdict} ({outcome.detail})"
            )
        lines.append(
            f"| {skill} | {case_id} {name} | {kind} | " + " | ".join(row) + " |"
        )
    lines += [
        "",
        "## Totals",
        "",
        "| Model | Pass | Fail | Skipped |",
        "|---|---|---|---|",
    ]
    for model in models:
        mine = [o.verdict for o in outcomes if o.model == model]
        lines.append(
            f"| {model} | {mine.count('pass')} | {mine.count('fail')} | {mine.count('skipped')} |"
        )
    return "\n".join(lines) + "\n"


def run_evals(
    skills: Sequence[str],
    models: Sequence[str],
    *,
    checkout: str | Path,
    out_dir: str | Path,
    agent_factory: AgentFactory | None = None,
    **agent_options: Any,
) -> EvalReport:
    """Run the evals of each skill with each model and write `results.md` and `results.json` to `out_dir`.

    Every case and model gets a fresh copy of the checkout and a fresh work dir, unattended.
    `agent_options` go to `RuleAgent` (for example `skills_dir`, `base_url`, `num_ctx`);
    `agent_factory` replaces the construction of the agent altogether.
    """
    if not models:
        raise UsageError(
            "no model to evaluate", hint="pass --model PROVIDER:MODEL at least once"
        )
    repo = Path(checkout).expanduser().resolve()
    out = Path(out_dir).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)

    def default_factory(model: str, sandbox: Path, work_dir: Path) -> RuleAgent:
        return RuleAgent(
            model,
            checkout=sandbox,
            work_dir=work_dir,
            mode="unattended",
            **agent_options,
        )

    factory = agent_factory or default_factory
    sources = skill_sources(
        resolve_skills_dir(agent_options.get("skills_dir")),
        agent_options.get("extra_skills", ()),
    )
    known = {info.name: info for info in discover_skills(sources)}
    unknown = [name for name in skills if name not in known]
    if unknown:
        raise UsageError(
            f"unknown skill: {', '.join(unknown)}",
            hint=f"available skills: {', '.join(known)}",
        )
    commit = _fixed_commit(repo)
    outcomes: list[EvalOutcome] = []
    for skill in skills:
        for case in load_cases(known[skill].path):
            for model in models:
                if case.skip_reason is not None:
                    outcomes.append(
                        EvalOutcome(
                            case.skill,
                            case.id,
                            case.name,
                            case.kind,
                            model,
                            "skipped",
                            case.skip_reason,
                        )
                    )
                    continue
                run_dir = out / "runs" / _slug(model) / f"{skill}-{case.id}"
                run_dir.mkdir(parents=True, exist_ok=True)
                with sandbox_checkout(repo, run_dir / "checkout", commit) as sandbox:
                    removed = remove_ground_truth(sandbox, case.ground_truth)
                    for name, content in case.fixtures.items():
                        _inside(sandbox, name).write_text(content, encoding="utf-8")
                    outcomes.append(
                        _run_case(
                            case,
                            model,
                            factory(model, sandbox, run_dir / "work"),
                            removed,
                        )
                    )
    markdown_path = out / "results.md"
    json_path = out / "results.json"
    markdown_path.write_text(_markdown(list(models), outcomes), encoding="utf-8")
    json_path.write_text(
        json.dumps(
            {
                "commit": commit,
                "models": list(models),
                "outcomes": [asdict(o) for o in outcomes],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return EvalReport(
        models=list(models),
        outcomes=outcomes,
        markdown_path=markdown_path,
        json_path=json_path,
    )
