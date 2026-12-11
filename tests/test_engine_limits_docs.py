"""#134: the Snort and Suricata engine limits seen in US26, with tested fallback excerpts kept in sync.

The excerpts in the two generators' references/feasibility.md and in the converters' mapping notes are copied
from the rule files that examples/2026-12-06-engine-limits-us26/ tested on the US26 batch-3 lab traces
(evidence/results.txt); check_doc_snippets.py (the learn-then-detect checker) keeps them verbatim.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest
from helpers import REAL_SKILLS, REPO_ROOT

BUNDLE = REPO_ROOT / "examples" / "2026-12-06-engine-limits-us26"
SNIPPETS = (
    REPO_ROOT
    / "examples"
    / "2026-12-04-learn-then-detect"
    / "scripts"
    / "check_doc_snippets.py"
)
DOCS = {
    "snort-rule-generator/references/feasibility.md": ["1096010", "1096015"],
    "suricata-rule-generator/references/feasibility.md": ["1097005", "1097003"],
    "snort-to-mmt-rule/references/snort-mapping.md": ["1096015"],
    "suricata-to-mmt-rule/references/suricata-mapping.md": ["1097005"],
}


def checker():
    spec = importlib.util.spec_from_file_location("check_doc_snippets", SNIPPETS)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("doc", list(DOCS))
def test_every_excerpt_is_copied_from_a_tested_rule(doc: str) -> None:
    text = (REAL_SKILLS / doc).read_text(encoding="utf-8")
    markers = re.findall(r"<!-- snippet: (\S+) -->", text)

    assert markers and all(
        m.startswith("examples/2026-12-06-engine-limits-us26/") for m in markers
    )
    assert [re.match(r".*/(\d+)\.", m).group(1) for m in markers] == DOCS[doc]
    assert checker().main(["--doc", str(REAL_SKILLS / doc)]) == 0


def test_a_drifted_excerpt_fails(tmp_path: Path) -> None:
    doc = REAL_SKILLS / "snort-rule-generator" / "references" / "feasibility.md"
    drifted = tmp_path / "feasibility.md"
    drifted.write_text(
        doc.read_text(encoding="utf-8").replace(
            'content:"|16 00|",distance 14', 'content:"|17 00|",distance 14', 1
        ),
        encoding="utf-8",
    )

    assert checker().main(["--doc", str(drifted), "--root", str(REPO_ROOT)]) == 2


def results() -> str:
    return (BUNDLE / "evidence" / "results.txt").read_text(encoding="utf-8")


def test_every_fallback_passed_test_rule_on_the_lab_traces() -> None:
    out = results()
    for step in (
        "T1 snort 1096010",
        "T2 snort 1096015",
        "T3 suricata 1097005",
        "T4 suricata 1097003",
    ):
        block = out.split(f"### {step}", 1)[1].split("\n### ", 1)[0]
        assert block.rstrip().endswith("RESULT PASS"), step
        assert "FAIL" not in block, step


@pytest.mark.parametrize(
    ("step", "wanted"),
    [
        (
            "L1 snort",
            [
                "alerts sid 1096905: 0",
                "alerts sid 1096906: 2",
                "has no service with dce_iface",
            ],
        ),
        (
            "L2 snort",
            ['invalid argument dce_opnum: = "6,22"', "PASS lint      1 rule(s) loaded"],
        ),
        (
            "L3 snort",
            [
                "alerts sid 1096903: 0",
                "alerts sid 1096908: 0",
                "alerts sid 1096909: 0",
                "auth3s=2",
            ],
        ),
        ("L4 snort", ["alerts sid 1096904: 1"]),
        ("L5 snort", ["no buffer matches 'cert|ssl|tls'"]),
        ("L6 suricata", ["alerts sid 1097901: 0 sid 1097902: 0", "('REQUEST', 3): 1"]),
        ("L7 suricata", ["alerts sid 1097903: 1"]),
        ("L8 suricata", ["mixes keywords with conflicting directions"]),
        ("L9 suricata", ["alerts sid 1097905: 0"]),
    ],
)
def test_the_documented_limits_are_the_measured_ones(
    step: str, wanted: list[str]
) -> None:
    block = results().split(f"### {step}", 1)[1].split("\n### ", 1)[0]
    for text in wanted:
        assert text in block, (step, text)


def section(skill: str, heading: str) -> str:
    text = (REAL_SKILLS / skill / "references" / "feasibility.md").read_text(
        encoding="utf-8"
    )
    return text.split(heading, 1)[1].split("\n## ", 1)[0]


def test_the_feasibility_docs_name_each_limit_and_the_fallback() -> None:
    snort = section(
        "snort-rule-generator", "## DCE/RPC and TLS limits measured in US26"
    )
    suricata = section(
        "suricata-rule-generator", "## DCE/RPC, HTTP and TLS limits measured in US26"
    )

    for text in (
        'dce_opnum:"6,22"',
        'dce_opnum:"6-8"',
        "service:netbios-ssn",
        "certificate",
        "flowbits:noalert",
        "WORKAROUND",
        "#134",
    ):
        assert text in snort, text
    for text in (
        "NTLM",
        "winreg",
        "not reproduced",
        "conflicting directions",
        "raw inspection",
        "noalert",
        "#134",
    ):
        assert text in suricata, text
