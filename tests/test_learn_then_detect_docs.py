"""#95: learn-then-detect rule patterns — the reference doc, the skill pointers and the Snort/Suricata limit."""

from __future__ import annotations

import importlib.util
import xml.dom.minidom

import pytest
from helpers import REAL_SKILLS, REPO_ROOT

BUNDLE = REPO_ROOT / "examples" / "2026-12-04-learn-then-detect"
DOC = REAL_SKILLS / "mmt-rule-generator" / "references" / "learn-then-detect.md"
CHECKER = BUNDLE / "scripts" / "check_doc_snippets.py"
RULES = [
    "295.ip_mac_binding_arp",
    "296.ip_mac_binding_frame",
    "297.new_peer",
    "298.new_port",
    "299.host_rate_baseline",
]
NO_BASELINE = "cannot learn a baseline from the trace itself"


def load_checker():
    spec = importlib.util.spec_from_file_location("check_doc_snippets", CHECKER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def section(text: str, start: str, end: str) -> str:
    assert start in text, f"no {start!r}"
    return text.split(start, 1)[1].split(end, 1)[0]


def test_every_doc_excerpt_is_copied_from_a_tested_rule(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert load_checker().main([]) == 0
    out = capsys.readouterr().out
    assert out.rstrip().endswith("RESULT PASS")
    for rule in RULES:
        assert (
            f"match examples/2026-12-04-learn-then-detect/mmt-rules/{rule}.xml" in out
        ), f"no excerpt of {rule}"


def test_an_excerpt_that_drifts_from_its_rule_fails(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    drifted = tmp_path / "learn-then-detect.md"
    drifted.write_text(
        DOC.read_text(encoding="utf-8").replace("LTD_SLOTS 4096", "LTD_SLOTS 4097", 1),
        encoding="utf-8",
    )
    assert load_checker().main(["--doc", str(drifted)]) == 2
    out = capsys.readouterr().out
    assert (
        "block is not a verbatim excerpt of examples/2026-12-04-learn-then-detect/mmt-rules/295.ip_mac_binding_arp.xml"
        in out
    )
    assert "RESULT FAIL (1 excerpt(s))" in out


def test_a_bad_marker_fails(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    doc = tmp_path / "doc.md"
    doc.write_text(
        "<!-- snippet: examples/no-such-rule.xml -->\n```xml\n<beginning/>\n```\n"
        "<!-- snippet: ../outside.xml -->\n```xml\n<beginning/>\n```\n"
        "<!-- snippet: examples/2026-12-04-learn-then-detect/mmt-rules/297.new_peer.xml -->\nprose, no block\n",
        encoding="utf-8",
    )
    assert load_checker().main(["--doc", str(doc)]) == 2
    out = capsys.readouterr().out
    assert "examples/no-such-rule.xml not found" in out
    assert "../outside.xml is outside" in out
    assert "is not followed by a closed fenced code block" in out


def test_a_doc_without_markers_fails(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    doc = tmp_path / "doc.md"
    doc.write_text(
        "# Learn-then-detect\n\n```xml\n<beginning/>\n```\n", encoding="utf-8"
    )
    assert load_checker().main(["--doc", str(doc)]) == 2
    assert "no '<!-- snippet: <path> -->' marker" in capsys.readouterr().out


def test_the_doc_has_the_three_patterns_the_window_and_bounded_state() -> None:
    text = DOC.read_text(encoding="utf-8")
    for heading in (
        "## Pattern 1: IP–MAC binding",
        "## Pattern 2: new peer and new port",
        "## Pattern 3: per-host rate baseline",
    ):
        assert heading in text
    window = section(text, "## The learning window", "\n## ")
    for name in (
        "MMT_SEC_<TOPIC>_LEARN_MODE",
        "MMT_SEC_<TOPIC>_LEARN_SECS",
        "MMT_SEC_<TOPIC>_LEARN_PKTS",
    ):
        assert name in window
    state = section(text, "## Bounded state", "\n## ")
    for name in ("LTD_SLOTS", "LTD_MAX_KEYS", "BIND_MACS", "on_unload()"):
        assert name in state


def test_skill_md_step_3_says_when_to_pick_learn_then_detect() -> None:
    skill = (REAL_SKILLS / "mmt-rule-generator" / "SKILL.md").read_text(
        encoding="utf-8"
    )
    step3 = section(skill, "## Step 3", "## Step 4")
    assert "references/learn-then-detect.md` → *When to use one*" in step3
    assert "Do not pick one when" in step3
    assert "## When to use one" in DOC.read_text(encoding="utf-8")


@pytest.mark.parametrize("skill", ["snort-rule-generator", "suricata-rule-generator"])
def test_snort_and_suricata_say_they_cannot_learn_a_baseline(skill: str) -> None:
    limits = section(
        (REAL_SKILLS / skill / "references" / "feasibility.md").read_text(
            encoding="utf-8"
        ),
        "## Known limits",
        "\n## ",
    )
    assert NO_BASELINE in limits
    step4 = section(
        (REAL_SKILLS / skill / "SKILL.md").read_text(encoding="utf-8"),
        "## Step 4",
        "## Step 5",
    )
    assert NO_BASELINE in step4
    assert "/mmt-rule-generator" in step4


@pytest.mark.parametrize("rule", RULES)
def test_each_rule_learns_in_a_delay_zero_rule_with_the_em_call_in_event_2(
    rule: str,
) -> None:
    # Event 2 runs once per packet only on the engine's single-packet path (two events, delay 0);
    # with delay_max > 0 it runs once per pending instance and would learn each packet several times.
    dom = xml.dom.minidom.parse(str(BUNDLE / "mmt-rules" / f"{rule}.xml"))
    (prop,) = dom.getElementsByTagName("property")
    assert prop.getAttribute("delay_max") == "0"
    events = prop.getElementsByTagName("event")
    assert [e.getAttribute("event_id") for e in events] == ["1", "2"]
    assert events[1].getAttribute("boolean_expression").startswith("(#em_")


def test_no_rule_file_lives_under_references() -> None:
    assert not list((REAL_SKILLS / "mmt-rule-generator" / "references").rglob("*.xml"))
