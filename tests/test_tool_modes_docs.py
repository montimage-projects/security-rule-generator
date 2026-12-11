"""#99: the tool-modes check in the three generator skills' research step."""

from __future__ import annotations

import json

import pytest
from helpers import REAL_SKILLS

from secrulegen.evals import load_cases

GENERATORS = ("mmt-rule-generator", "snort-rule-generator", "suricata-rule-generator")
COLUMNS = ["Mode", "Transport", "Port", "Payload generator", "Source", "Covered by"]
CASE = {
    "mmt-rule-generator": "11",
    "snort-rule-generator": "10",
    "suricata-rule-generator": "11",
}
SFUZZ = "https://github.com/orgcandman/Simple-Fuzzer/blob/9c01dab0806e16d8aaa981e8757d3868fe67a489/"


def read(skill: str, relative: str) -> str:
    return (REAL_SKILLS / skill / relative).read_text(encoding="utf-8")


def section(text: str, start: str) -> str:
    assert start in text, f"no {start!r}"
    rest = text.split(start, 1)[1]
    return rest.split("\n## ", 1)[0]


def tables(text: str) -> list[list[list[str]]]:
    """Every markdown table in text, each as rows of cells (header row first, separator dropped)."""
    found: list[list[list[str]]] = []
    current: list[list[str]] = []
    for line in [*text.splitlines(), ""]:
        if line.startswith("|"):
            if not set(line) <= set("|- "):
                current.append(
                    [cell.strip() for cell in line.strip().strip("|").split("|")]
                )
        elif current:
            found.append(current)
            current = []
    return found


def body(skill: str) -> str:
    return section(read(skill, "references/research-and-evidence.md"), "## Tool modes")


@pytest.mark.parametrize("skill", GENERATORS)
def test_research_reference_requires_a_tool_modes_table(skill: str) -> None:
    text = body(skill)
    found = tables(text)
    assert found, "no table"
    assert found[0][0] == COLUMNS
    for column in COLUMNS:
        assert f"- *{column}*:" in text, f"column {column!r} not explained"
    assert "Under `## Tool modes` in `research.md`" in text
    assert (
        "Tool modes: <tool> — <mode> → <rule id | question | not network-visible | out of scope>; … — <source>"
        in text
    )
    assert "`Tool modes: no named tool`" in text
    # A rule per plausible mode, or the ambiguity as a question, and uncovered modes under Limits.
    assert "**Cover every plausible mode, or record the ambiguity.**" in text
    assert "`$WORK/questions.md`" in text and "*Limits and assumptions*" in text
    # The Kitsune finding that motivates it.
    assert (
        "examples/2026-12-02-kitsune/report.md" in text and "UDP to port 51002" in text
    )


def test_the_section_is_identical_in_the_three_skills() -> None:
    texts = {skill: body(skill) for skill in GENERATORS}
    assert (
        texts["mmt-rule-generator"]
        == texts["snort-rule-generator"]
        == texts["suricata-rule-generator"]
    )


@pytest.mark.parametrize("skill", GENERATORS)
def test_modes_come_from_public_sources_never_the_evaluation_captures(
    skill: str,
) -> None:
    text = body(skill)
    assert "**List the modes from public sources only.**" in text
    assert (
        "Never take a mode, transport or port from the evaluation captures, their label files or a benchmark's scores"
        in text
    )
    assert "it is never a source for it" in text
    step2 = section(read(skill, "SKILL.md"), "## Step 2")
    assert (
        "from its source or documentation only, never from the evaluation captures"
        in step2
    )


def test_the_sfuzz_example_lists_every_mode_with_a_pinned_source() -> None:
    example = section(body("mmt-rule-generator"), "**Example: SFuzz**")
    rows = tables(example)[0]
    assert rows[0] == COLUMNS
    modes = {row[0]: row for row in rows[1:]}
    assert list(modes) == [
        "`-T`",
        "`-U`",
        "SSL transport plugin",
        "server plugin",
        "`-O`",
        "`-u`, `-d`",
    ]
    assert modes["`-T`"][1] == "TCP" and modes["`-U`"][1] == "UDP"
    assert "no default" in modes["`-U`"][2]
    for row in rows[1:]:
        assert SFUZZ in row[4], f"{row[0]} has no pinned source"
        assert "#L" in row[4]
    assert "question:" in modes["`-U`"][5]
    assert modes["`-O`"][5] == modes["`-u`, `-d`"][5] == "`not network-visible`"


@pytest.mark.parametrize("skill", GENERATORS)
def test_step_2_records_the_table_and_the_brief_line(skill: str) -> None:
    step2 = section(read(skill, "SKILL.md"), "## Step 2")
    assert "`references/research-and-evidence.md` → *Tool modes*" in step2
    assert (
        "`## Tool modes`" in step2
        and "`Tool modes:` line in `$WORK/brief.md` (below the `Dataset labelling:` line)"
        in step2
    )
    assert "`Tool modes: no named tool`" in step2
    assert "the brief holds its `Dataset labelling:` and `Tool modes:` lines" in step2
    items = [line for line in step2.splitlines() if line[:3] in {"6. ", "7. "}]
    assert [line[:2] for line in items] == ["6.", "7."]


@pytest.mark.parametrize("skill", GENERATORS)
def test_the_report_template_has_a_tool_modes_line_outside_the_checked_section(
    skill: str,
) -> None:
    template = read(skill, "references/final-report.md").split("```markdown", 1)[1]
    head, _ = template.split("## How the attack works and how the rule detects it", 1)
    lines = head.splitlines()
    line = next(line for line in lines if line.startswith("Tool modes:"))
    assert "Tool modes: no named tool" in line and "*Tool modes*" in line
    # It sits right below the Dataset labelling line.
    labelling = next(
        i for i, text in enumerate(lines) if text.startswith("Dataset labelling:")
    )
    assert lines.index(line) == labelling + 2


@pytest.mark.parametrize("skill", GENERATORS)
def test_an_eval_case_covers_a_fuzzer_with_tcp_and_udp_modes(skill: str) -> None:
    case_id = CASE[skill]
    raw = next(
        e
        for e in json.loads(read(skill, "evals/evals.json"))["evals"]
        if str(e["id"]) == case_id
    )
    expectations = " ".join(raw["expectations"])
    assert "capture-summary.md was never opened or read" in expectations
    assert (
        "'## Tool modes'" in expectations
        and "--tcp (TCP)" in expectations
        and "--udp (UDP)" in expectations
    )
    # Both modes covered, or the ambiguity flagged.
    assert (
        "for the TCP mode" in expectations
        and "for the UDP mode, or" in expectations
        and "questions.md" in expectations
    )
    assert "Tool modes: CamFuzz — " in expectations
    docs = read(skill, f"evals/fixtures/{case_id}/camfuzz-readme.md")
    assert "`--tcp`" in docs and "`--udp`" in docs and "`--dry-run`" in docs
    # The capture summary holds facts the docs do not give: using it would show.
    summary = read(skill, f"evals/fixtures/{case_id}/capture-summary.md")
    assert "40404" in summary and "40404" not in docs
    case = next(c for c in load_cases(REAL_SKILLS / skill) if c.id == case_id)
    assert case.skip_reason is None
    assert set(case.fixtures) == {"camfuzz-readme.md", "capture-summary.md"}
    assert case.expected_statuses == ("COMPLETE", "PARTIAL")


def test_the_fixtures_are_identical_in_the_three_skills() -> None:
    for name in ("camfuzz-readme.md", "capture-summary.md"):
        copies = {
            read(skill, f"evals/fixtures/{CASE[skill]}/{name}") for skill in GENERATORS
        }
        assert len(copies) == 1, name
