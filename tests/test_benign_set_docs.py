"""montimage-projects/cyberlab#53: the three generator skills attach cyberlab's default benign set the same way."""

from __future__ import annotations

import re

import pytest
from helpers import REAL_SKILLS

GENERATORS = ["mmt-rule-generator", "snort-rule-generator", "suricata-rule-generator"]
SCENARIOS = [
    "win-keepalive",
    "tls-retry-reset",
    "browser-cdn-burst",
    "dns",
    "rdp",
    "smb",
    "internet-scan",
]
# scenario -> the rule classes it must never gate (montimage-projects/cyberlab#53, amended plan B1)
EXCLUDED_FOR = {
    "win-keepalive": ["keep-alive", "slow HTTP", "slowloris"],
    "tls-retry-reset": [
        "reset bursts",
        "port scans",
        "T1046",
        "RST floods",
        "connection failures",
    ],
    "browser-cdn-burst": ["HTTP floods", "connection rates"],
    "dns": ["DNS"],
    "rdp": ["RDP"],
    "smb": ["SMB"],
    "internet-scan": ["scans", "T1046", "port sweeps"],
}


def reference(skill: str, name: str) -> str:
    return (REAL_SKILLS / skill / "references" / name).read_text(encoding="utf-8")


def default_benign_set(skill: str) -> str:
    text = reference(skill, "lab-traffic.md")
    match = re.search(
        r"^## Default benign set\n(.*?)(?=^## )", text, re.DOTALL | re.MULTILINE
    )
    assert match, f"{skill}: lab-traffic.md has no '## Default benign set' section"
    return match.group(1)


def exclusion_rows(skill: str) -> dict[str, str]:
    rows = re.findall(
        r"^\| `([a-z-]+)` \| [^|]+ \| ([^|]+) \|$",
        default_benign_set(skill),
        re.MULTILINE,
    )
    return {scenario: excluded.strip() for scenario, excluded in rows}


def test_lab_traffic_section_is_listed_in_its_contents_line() -> None:
    for skill in GENERATORS:
        assert (
            "[Default benign set](#default-benign-set)"
            in reference(skill, "lab-traffic.md").split("\n## ")[0]
        )


@pytest.mark.parametrize("skill", GENERATORS)
def test_every_scenario_has_an_exclusion_row(skill: str) -> None:
    rows = exclusion_rows(skill)

    assert list(rows) == SCENARIOS
    for scenario, classes in EXCLUDED_FOR.items():
        for rule_class in classes:
            assert rule_class in rows[scenario], (
                f"{skill}: {scenario} must not gate {rule_class} rules"
            )


def test_the_exclusion_table_is_identical_in_the_three_skills() -> None:
    tables = {
        skill: re.findall(r"^\|.*\|$", default_benign_set(skill), re.MULTILINE)
        for skill in GENERATORS
    }

    assert tables["snort-rule-generator"] == tables["mmt-rule-generator"]
    assert tables["suricata-rule-generator"] == tables["mmt-rule-generator"]


def test_attached_scenarios_gate_as_benign_and_the_shared_lab_is_reused() -> None:
    for skill in GENERATORS:
        section = default_benign_set(skill)
        assert "--from benign-noise" in section
        assert "one more `--benign`" in section
        assert "0 alerts" in section
        assert "Never exclude a scenario after seeing it alert" in section
        assert "HOME_NET `198.51.100.160/28`" in section


def accepted_options(skill: str) -> set[str]:
    script = (REAL_SKILLS / skill / "scripts" / "test_rule.sh").read_text(
        encoding="utf-8"
    )
    return set(re.findall(r"(--[a-z-]+)\)", script)) | set(
        re.findall(r"\|(--[a-z-]+)", script)
    )


@pytest.mark.parametrize("skill", GENERATORS)
def test_excluded_scenarios_use_only_options_test_rule_accepts(skill: str) -> None:
    section = default_benign_set(skill)
    options = accepted_options(skill)

    assert "--benign" in options
    if "--extra" in options:
        assert "may still be passed as `--extra`" in section
        assert "never gates" in section
    else:
        assert not re.search(r"as `--extra`|--extra [\"<$]", section), (
            f"{skill}: test_rule.sh has no --extra"
        )
        assert "outside the gate and never blocks COMPLETE" in section


def add_check_options() -> set[str]:
    script = (
        REAL_SKILLS / "mmt-rule-generator" / "scripts" / "add_check.sh"
    ).read_text(encoding="utf-8")
    return set(re.findall(r"^\s*(--[a-z-]+)\)", script, re.MULTILINE)) | set(
        re.findall(r";; (--[a-z-]+)\)", script)
    )


def test_mmt_documented_scenario_registration_uses_only_add_check_options() -> None:
    """#151: every add_check.sh command the MMT docs give takes only flags it accepts."""
    options = add_check_options()
    assert {"--id", "--pcap", "--name", "--regen", "--benign"} <= options
    docs = default_benign_set("mmt-rule-generator") + reference(
        "mmt-rule-generator", "integration-and-pr.md"
    )
    commands = re.findall(r"add_check\.sh( --[^`\n]*)", docs)
    assert any("--benign" in command for command in commands)
    for command in commands:
        for flag in re.findall(r"(?<!\S)(--[a-z-]+)", command):
            assert flag in options, f"add_check.sh has no {flag}: {command}"


def test_mmt_add_check_benign_gate_fails_on_an_alert_and_writes_nothing() -> None:
    script = (
        REAL_SKILLS / "mmt-rule-generator" / "scripts" / "add_check.sh"
    ).read_text(encoding="utf-8")
    gate = script.index('[ "$NEW" -eq 0 ] ||')
    assert gate < script.index('cp "$OUT/expect.csv" "$EXPECT"')
    assert "exit 2" in script[gate : script.index("\n", gate)]
    selftest = (
        REAL_SKILLS / "mmt-rule-generator" / "scripts" / "selftest.sh"
    ).read_text(encoding="utf-8")
    for case in (
        "add-benign",
        "add-benign-shared",
        "add-benign-alerts",
        "add-benign-alerts-clean",
    ):
        assert f"run_case {case} " in selftest


def test_mmt_test_rule_has_no_extra_option_and_snort_and_suricata_do() -> None:
    assert "--extra" not in accepted_options("mmt-rule-generator")
    assert "--extra" in accepted_options("snort-rule-generator")
    assert "--extra" in accepted_options("suricata-rule-generator")


@pytest.mark.parametrize("skill", GENERATORS)
def test_the_regression_gap_and_the_no_tuning_invariant_are_stated(skill: str) -> None:
    section = default_benign_set(skill)

    if (
        skill == "mmt-rule-generator"
    ):  # #151: add_check.sh --benign registers the scenarios
        assert "montimage-projects/security-rule-generator#151" in section
        assert "checked at writing time by `test_rule.sh` only" not in section
        assert "--name benign-noise.<attached scenario> --benign" in section
        assert "`regression.sh` then replays every registered scenario" in section
        assert "registers nothing" in section
    else:  # #109: register_test.sh --benign puts the scenarios in the regression suite
        assert "montimage-projects/security-rule-generator#109" in section
        assert '--lab "$R/labs/benign-noise" --variant noise' in section
        assert "--benign <attached scenario>.pcap" in section
        assert "`regression.sh` replays every scenario" in section
    assert (
        "Never tune a rule, a scenario or its knobs on the US26 or CIC-IDS2018 evaluation captures"
        in section
    )
    assert "post-hoc" in section


@pytest.mark.parametrize("skill", GENERATORS)
def test_a_cyberlab_without_the_template_caps_the_run_at_partial(skill: str) -> None:
    text = reference(skill, "lab-traffic.md")
    line = next(
        line for line in text.splitlines() if "benign scenarios unavailable" in line
    )

    assert "PARTIAL" in line
    assert "UNTESTED" in line


@pytest.mark.parametrize("skill", GENERATORS)
def test_research_keeps_the_same_protocol_benign_and_requires_the_default_set(
    skill: str,
) -> None:
    text = reference(skill, "research-and-evidence.md")

    assert "**same protocol" in text
    assert "proves nothing about false positives" not in text
    assert "**Default benign set, required too.**" in text
    assert "required false-positive evidence" in text
    assert "## Benign scenarios" in text


@pytest.mark.parametrize("skill", GENERATORS)
def test_step_6_passes_the_attached_scenarios_to_test_rule(skill: str) -> None:
    text = (REAL_SKILLS / skill / "SKILL.md").read_text(encoding="utf-8")
    step6 = text.split("## Step 6", 1)[1].split("## Step 7", 1)[0]

    assert re.search(
        r"--benign \"?[^ ]*benign-noise/out/<attached scenario>\.pcap", step6
    )
