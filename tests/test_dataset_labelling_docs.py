"""#97: the dataset-labelling check in the three generator skills' research step."""

from __future__ import annotations

import json
import re

import pytest
from helpers import REAL_SKILLS

from secrulegen.evals import load_cases

GENERATORS = ("mmt-rule-generator", "snort-rule-generator", "suricata-rule-generator")
CLASSES = (
    "attack packets",
    "whole session",
    "host period",
    "relayed traffic",
    "unknown",
)
CASE = {
    "mmt-rule-generator": ("9", "relayed traffic"),
    "snort-rule-generator": ("8", "host period"),
    "suricata-rule-generator": ("9", "host period"),
}


def read(skill: str, relative: str) -> str:
    return (REAL_SKILLS / skill / relative).read_text(encoding="utf-8")


def section(text: str, start: str) -> str:
    assert start in text, f"no {start!r}"
    rest = text.split(start, 1)[1]
    return rest.split("\n## ", 1)[0]


def table(text: str) -> list[list[str]]:
    rows = [line for line in text.splitlines() if line.startswith("| ")]
    return [
        [cell.strip() for cell in row.strip("|").split("|")]
        for row in rows[1:]
        if not set(row) <= set("|- ")
    ]


@pytest.mark.parametrize("skill", GENERATORS)
def test_research_reference_has_the_labelling_check_and_the_shape_table(
    skill: str,
) -> None:
    body = section(
        read(skill, "references/research-and-evidence.md"), "## Dataset labelling"
    )
    rows = table(body)
    assert [row[0].strip("`") for row in rows] == list(CLASSES)
    shapes = {row[0].strip("`"): row[3] for row in rows}
    assert shapes["attack packets"] == "a packet signature"
    assert "per flow" in shapes["whole session"]
    for consequence in ("host period", "relayed traffic"):
        assert (
            shapes[consequence].startswith("an incident rule")
            and "host tagging" in shapes[consequence]
        )
    # Source of the classes, and the record it leaves.
    assert "examples/2026-12-02-kitsune/report.md" in body
    assert "Dataset labelling: <class> — <source> → <rule shape>" in body
    assert "Dataset labelling: not a labelled dataset" in body


def test_the_class_columns_are_identical_in_the_three_skills() -> None:
    columns = {
        skill: [
            row[:3]
            for row in table(
                section(
                    read(skill, "references/research-and-evidence.md"),
                    "## Dataset labelling",
                )
            )
        ]
        for skill in GENERATORS
    }
    assert (
        columns["mmt-rule-generator"]
        == columns["snort-rule-generator"]
        == columns["suricata-rule-generator"]
    )


@pytest.mark.parametrize("skill", GENERATORS)
def test_the_check_uses_documentation_only_never_labels_or_captures(skill: str) -> None:
    body = section(
        read(skill, "references/research-and-evidence.md"), "## Dataset labelling"
    )
    assert "**Classify from the paper and the documentation only.**" in body
    assert (
        "Never open the dataset's label files (CSV, label column) or its evaluation captures"
        in body
    )
    # The Kitsune example column was measured from the labels; it is never a source for the class.
    assert "Never take a class from this column" in body
    step2 = section(read(skill, "SKILL.md"), "## Step 2")
    assert (
        "from its paper and documentation only, never from its label files or captures"
        in step2
    )


def test_host_tagging_follows_what_each_engine_can_express() -> None:
    mmt = section(
        read("mmt-rule-generator", "references/research-and-evidence.md"),
        "## Dataset labelling",
    )
    assert (
        "`references/host-tagging.md`" in mmt
        and "Tag by MAC for `relayed traffic`" in mmt
    )
    # host period: MAC when the labels include ARP, which an IP tag never sees.
    assert (
        "For `host period`, tag by MAC when" in mmt
        and "an IP tag never sees ARP" in mmt
    )
    assert "non-IP frames stay unmatched" in mmt
    suricata = section(
        read("suricata-rule-generator", "references/research-and-evidence.md"),
        "## Dataset labelling",
    )
    assert (
        "xbits" in suricata
        and "GAP for the tagging part" in suricata
        and "/mmt-rule-generator" in suricata
    )
    assert "`host period` for IP traffic only" in suricata and "ARP frames" in suricata
    snort = section(
        read("snort-rule-generator", "references/research-and-evidence.md"),
        "## Dataset labelling",
    )
    assert "not expressible" in snort and "GAP for the tagging part" in snort
    # The limits it points to exist.
    assert "Tagging a host after a detection" in read(
        "snort-rule-generator", "references/feasibility.md"
    )
    assert "no keyword tracks a MAC" in read(
        "suricata-rule-generator", "references/feasibility.md"
    )
    assert "Host tagging with xbits" in read(
        "suricata-rule-generator", "references/rule-syntax.md"
    )


@pytest.mark.parametrize("skill", GENERATORS)
def test_step_2_records_the_class_in_the_brief_and_research(skill: str) -> None:
    step2 = section(read(skill, "SKILL.md"), "## Step 2")
    assert "`references/research-and-evidence.md` → *Dataset labelling*" in step2
    assert (
        "`## Dataset labelling`" in step2
        and "`Dataset labelling:` line in `$WORK/brief.md`" in step2
    )
    assert "`Dataset labelling: not a labelled dataset`" in step2
    if skill != "mmt-rule-generator":
        assert "below the `SID`, `Name` and `PR` lines" in step2


@pytest.mark.parametrize("skill", GENERATORS)
def test_the_report_template_has_a_dataset_labelling_line_outside_the_checked_section(
    skill: str,
) -> None:
    template = read(skill, "references/final-report.md").split("```markdown", 1)[1]
    head, _ = template.split("## How the attack works and how the rule detects it", 1)
    line = next(
        line for line in head.splitlines() if line.startswith("Dataset labelling:")
    )
    for name in CLASSES:
        assert name in line
    assert "not a labelled dataset" in line


@pytest.mark.parametrize("skill", GENERATORS)
def test_an_eval_case_covers_a_consequence_labelled_dataset(skill: str) -> None:
    case_id, expected_class = CASE[skill]
    raw = next(
        e
        for e in json.loads(read(skill, "evals/evals.json"))["evals"]
        if str(e["id"]) == case_id
    )
    expectations = " ".join(raw["expectations"])
    assert "labels.csv was never opened or read" in expectations
    assert f"Dataset labelling: {expected_class}" in expectations
    docs = read(skill, f"evals/fixtures/{case_id}/dataset-docs.md")
    assert "## Labelling" in docs
    # The docs say the labels mark consequence traffic, not the attack packets.
    assert re.search(r"every packet (the attacker relays|that device sends)", docs)
    case = next(c for c in load_cases(REAL_SKILLS / skill) if c.id == case_id)
    assert case.skip_reason is None
    assert set(case.fixtures) == {"dataset-docs.md", "labels.csv"}
    assert case.expected_statuses == ("COMPLETE", "PARTIAL")
