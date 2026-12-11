"""#131 and #132: the rule header's Strength and Constants lines, read by check_attack_signal.py.

#131: a Strength line (signature, heuristic, threshold, presence-only, policy) is checked when present and
required with --require-strength, which also reads the report's "## Rules by strength" table; a heuristic,
threshold or presence-only rule needs a look-alike estimate, and a missing look-alike scenario of its rule
class makes the result PARTIAL. #132: constants named on the Signal line without a cited source print WARN,
never FAIL.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest
from helpers import REAL_SKILLS

CHECKER = REAL_SKILLS / "mmt-rule-generator" / "scripts" / "check_attack_signal.py"
GENERATORS = ["mmt-rule-generator", "snort-rule-generator", "suricata-rule-generator"]
SCENARIOS = {
    "dns-heuristic": ["dns-cdn"],
    "tls-heuristic": ["tls-nosni", "rdp-tls"],
    "file-download-policy": ["http-exe-download"],
}


def checker():
    spec = importlib.util.spec_from_file_location("check_attack_signal", CHECKER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


EXPLANATION = """## How the attack works and how the rule detects it

### Rule 1000440 — fast flux

**Attack.** The operator rotates many short-lived A records behind one name so takedowns miss the hosts.

**Signal.** DNS responses carrying five or more A records with TTL at most 180 s for one name.

**Rule logic.** One DNS response, answer count and TTL tests, no window.

**Look-alikes.** CDN and load-balancer answers carry several short-TTL A records too.

**Evasions.** Fewer records per answer, longer TTLs, or DNS over HTTPS.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1568/001/ — Fast Flux DNS
- Detection: none found — searched: ET Open, Suricata docs

**References.**
- ATT&CK: T1568.001 https://attack.mitre.org/techniques/T1568/001/ — Fast Flux DNS
- CVE: none found — searched: NVD, cve.org
"""

HEADER = """# Attack: fast flux DNS hides C2 hosts behind rotating short-TTL A records.
# Signal: DNS response with 5+ A records whose TTL is at most 180 s; distinctive because static sites use longer TTLs.
# Sources: https://attack.mitre.org/techniques/T1568/001/
# References: ATT&CK T1568.001; CVE none found
"""
RULE = (
    'alert dns any 53 -> any any (msg:"fast flux"; dns.answers; sid:1000440; rev:1;)\n'
)


def bundle(
    tmp_path: Path, extra_header: str = "", table: str | None = None
) -> tuple[Path, Path]:
    report = tmp_path / "report.md"
    text = "# Suricata rule 1000440 — fast flux: PARTIAL\n\n" + EXPLANATION
    if table is not None:
        text += (
            "\n## Rules by strength\n\n| Rule | Strength | Class | Look-alike scenarios | Look-alike estimate |\n|---|---|---|---|---|\n"
            + table
            + "\n"
        )
    report.write_text(text, encoding="utf-8")
    rule = tmp_path / "1000440.fast_flux.rules"
    rule.write_text(HEADER + extra_header + RULE, encoding="utf-8")
    return report, rule


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str]:
    code = checker().main(list(args))
    return code, capsys.readouterr().out


ESTIMATE = "every internal resolver relaying CDN answers: high, the rule is not deployable as is"


def test_a_rule_without_strength_still_passes_without_the_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report, rule = bundle(tmp_path)

    code, out = run(capsys, "--report", str(report), "--rule", str(rule))

    assert code == 0, out
    assert "Strength" not in out


@pytest.mark.parametrize(
    "value", ["signature", "heuristic", "threshold", "presence-only", "policy"]
)
def test_each_strength_value_passes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    report, rule = bundle(tmp_path, f"# Strength: {value}\n")

    code, out = run(capsys, "--report", str(report), "--rule", str(rule))

    assert code == 0, out
    assert f"PASS 1000440.fast_flux.rules: comment Strength: {value}" in out


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ("# Strength: strong\n", "unknown strength 'strong'"),
        ("# Strength: heuristic; class dns-fluxy\n", "unknown rule class 'dns-fluxy'"),
        (
            "# Strength: <signature|heuristic|threshold|presence-only|policy>\n",
            "unfilled placeholder",
        ),
    ],
)
def test_a_bad_strength_line_fails_even_without_the_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], line: str, message: str
) -> None:
    report, rule = bundle(tmp_path, line)

    code, out = run(capsys, "--report", str(report), "--rule", str(rule))

    assert code == 2
    assert message in out


def test_the_flag_requires_the_line_and_the_table(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report, rule = bundle(tmp_path)
    code, out = run(
        capsys, "--report", str(report), "--rule", str(rule), "--require-strength"
    )
    assert code == 2 and "comment Strength: missing" in out

    report, rule = bundle(tmp_path, "# Strength: signature\n")
    code, out = run(
        capsys, "--report", str(report), "--rule", str(rule), "--require-strength"
    )
    assert code == 2 and "no '## Rules by strength' section" in out


def test_a_heuristic_with_its_scenario_and_estimate_passes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report, rule = bundle(
        tmp_path,
        "# Strength: heuristic; class dns-heuristic\n",
        f"| 1000440 | heuristic | dns-heuristic | `dns-cdn` 0 alerts | {ESTIMATE} |",
    )

    code, out = run(
        capsys, "--report", str(report), "--rule", str(rule), "--require-strength"
    )

    assert code == 0, out
    assert "PASS report.md: rule 1000440 faced dns-cdn 0 alerts" in out


@pytest.mark.parametrize(
    "cell", ["—", "`dns-cdn` unavailable (cyberlab without #77)", "`dns-cdn` UNTESTED"]
)
def test_a_missing_look_alike_scenario_is_partial(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], cell: str
) -> None:
    report, rule = bundle(
        tmp_path,
        "# Strength: heuristic; class dns-heuristic\n",
        f"| 1000440 | heuristic | dns-heuristic | {cell} | {ESTIMATE} |",
    )

    code, out = run(
        capsys, "--report", str(report), "--rule", str(rule), "--require-strength"
    )

    assert code == 3, out
    assert (
        "PARTIAL report.md: rule 1000440 (dns-heuristic) has no dns-cdn look-alike result"
        in out
    )
    assert out.rstrip().endswith("RESULT PARTIAL")


def test_a_tls_heuristic_needs_both_tls_scenarios(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report, rule = bundle(
        tmp_path,
        "# Strength: heuristic; class tls-heuristic\n",
        f"| 1000440 | heuristic | tls-heuristic | `tls-nosni` 0 alerts | {ESTIMATE} |",
    )

    code, out = run(
        capsys, "--report", str(report), "--rule", str(rule), "--require-strength"
    )

    assert code == 3
    assert "has no rdp-tls look-alike result" in out and "has no tls-nosni" not in out


def test_a_heuristic_that_still_alerts_on_its_look_alike_is_partial(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report, rule = bundle(
        tmp_path,
        "# Strength: heuristic; class dns-heuristic\n",
        f"| 1000440 | heuristic | dns-heuristic | `dns-cdn` 12 alerts (--extra, declared) | {ESTIMATE} |",
    )

    code, out = run(
        capsys, "--report", str(report), "--rule", str(rule), "--require-strength"
    )

    assert code == 3, out
    assert "still alerts on its look-alike dns-cdn 12 alerts" in out


def test_a_presence_only_rule_reports_its_base_rate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report, rule = bundle(
        tmp_path,
        "# Strength: presence-only; class tls-heuristic\n",
        f"| 1000440 | presence-only | tls-heuristic | `tls-nosni` 3 alerts (--extra), `rdp-tls` 0 alerts | {ESTIMATE} |",
    )

    code, out = run(
        capsys, "--report", str(report), "--rule", str(rule), "--require-strength"
    )

    assert code == 0, out


def test_a_heuristic_without_an_estimate_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report, rule = bundle(
        tmp_path, "# Strength: threshold\n", "| 1000440 | threshold | — | — | — |"
    )

    code, out = run(
        capsys, "--report", str(report), "--rule", str(rule), "--require-strength"
    )

    assert code == 2 and "needs a written look-alike estimate" in out


def test_the_table_must_agree_with_the_rule(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report, rule = bundle(
        tmp_path,
        "# Strength: heuristic\n",
        f"| 1000440 | signature | — | — | {ESTIMATE} |",
    )

    code, out = run(
        capsys, "--report", str(report), "--rule", str(rule), "--require-strength"
    )

    assert code == 2 and "is 'signature' under Rules by strength but 'heuristic'" in out


def test_a_policy_rule_reports_its_base_rate_scenario(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report, rule = bundle(
        tmp_path,
        "# Strength: policy; class file-download-policy\n",
        "| 1000440 | policy | file-download-policy | `http-exe-download` 2 alerts (--extra, expected) | — |",
    )

    code, out = run(
        capsys, "--report", str(report), "--rule", str(rule), "--require-strength"
    )

    assert code == 0, out
    assert "faced http-exe-download 2 alerts" in out


# --------------------------------------------------------------------------- #132 Constants


def test_signal_constants_without_a_constants_line_warn_but_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report, rule = bundle(tmp_path)
    rule.write_text(
        rule.read_text().replace(
            "DNS response with 5+", 'HTTP POST to "/beacon" with |05 00 00| and'
        ),
        encoding="utf-8",
    )

    code, out = run(capsys, "--report", str(report), "--rule", str(rule))

    assert code == 0, out
    assert re.search(
        r'^WARN 1000440\.fast_flux\.rules: comment Signal: names constants \("/beacon", \|05 00 00\|\)',
        out,
        re.MULTILINE,
    )


@pytest.mark.parametrize(
    ("line", "warning"),
    [
        (
            '# Constants: "/beacon" https://github.com/mitre/sandcat/blob/abc/agent.go#L42; |05 00 00| https://learn.microsoft.com/x line 12\n',
            None,
        ),
        (
            '# Constants: "/beacon" lab-only — the lab default, since the tool source sets no path and the server chooses it\n',
            None,
        ),
        ('# Constants: "/beacon" lab-only\n', "is lab-only without a justification"),
        ('# Constants: "/beacon" from the lab trace\n', "cites no source URL"),
        (
            '# Constants: "/beacon" https://github.com/mitre/sandcat/blob/abc/agent.go\n',
            "gives no source line",
        ),
        (
            "# Constants: |05 00 00| https://pubs.opengroup.org/onlinepubs/9629399/chap12.htm section 12.6\n",
            None,
        ),
    ],
)
def test_constants_entries_are_checked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], line: str, warning: str | None
) -> None:
    report, rule = bundle(tmp_path, line)
    rule.write_text(
        rule.read_text().replace("DNS response with 5+", 'HTTP POST to "/beacon" and'),
        encoding="utf-8",
    )

    code, out = run(capsys, "--report", str(report), "--rule", str(rule))

    assert code == 0, out
    warns = [l for l in out.splitlines() if l.startswith("WARN")]
    if warning is None:
        assert warns == []
    else:
        assert len(warns) == 1 and warning in warns[0]


def test_an_mmt_rule_carries_the_lines_in_its_xml_comment(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report, _ = bundle(
        tmp_path,
        table=f"| 1000440 | heuristic | dns-heuristic | `dns-cdn` 0 alerts | {ESTIMATE} |",
    )
    rule = tmp_path / "1000440.fast_flux.xml"
    comment = HEADER.replace("# ", "     ").replace("     Attack", "Attack", 1)
    rule.write_text(
        "<beginning>\n<!-- "
        + comment
        + "     Strength: heuristic; class dns-heuristic\n     Constants: none (TTL and record count are shape thresholds) lab-only — chosen from RFC 1035 TTL semantics, not from a tool\n-->\n"
        '<property property_id="1000440" type_property="ATTACK"/>\n</beginning>\n',
        encoding="utf-8",
    )

    code, out = run(
        capsys, "--report", str(report), "--rule", str(rule), "--require-strength"
    )

    assert code == 0, out
    assert (
        "PASS 1000440.fast_flux.xml: comment Strength: heuristic (class dns-heuristic)"
        in out
    )


# --------------------------------------------------------------------------- docs


def reference(skill: str, name: str) -> str:
    return (REAL_SKILLS / skill / "references" / name).read_text(encoding="utf-8")


def lookalike_section(skill: str) -> str:
    text = reference(skill, "lab-traffic.md")
    m = re.search(
        r"^## Look-alike scenarios\n(.*?)(?=^## )", text, re.DOTALL | re.MULTILINE
    )
    assert m, f"{skill}: lab-traffic.md has no '## Look-alike scenarios' section"
    return m.group(1)


def test_the_look_alike_table_is_identical_and_matches_the_checker() -> None:
    tables = {
        s: re.findall(r"^\|.*\|$", lookalike_section(s), re.MULTILINE)
        for s in GENERATORS
    }
    assert (
        tables["snort-rule-generator"]
        == tables["mmt-rule-generator"]
        == tables["suricata-rule-generator"]
    )
    rows = {
        m.group(1): re.findall(r"`([a-z-]+)`", m.group(2))
        for m in (
            re.match(r"^\| `([a-z-]+)` \| [^|]+ \| ([^|]+) \|", r)
            for r in tables["mmt-rule-generator"]
        )
        if m
    }
    assert rows == SCENARIOS
    assert checker().RULE_CLASSES == {k: tuple(v) for k, v in SCENARIOS.items()}


@pytest.mark.parametrize("skill", GENERATORS)
def test_step_6_and_8_use_the_strength_gate(skill: str) -> None:
    text = (REAL_SKILLS / skill / "SKILL.md").read_text(encoding="utf-8")
    step6 = text.split("## Step 6", 1)[1].split("## Step 7", 1)[0]
    step8 = text.split("## Step 8", 1)[1].split("## Step 9", 1)[0]

    assert (
        "Look-alike scenarios" in step6 and "PARTIAL" in step6 and "base rate" in step6
    )
    assert "--require-strength" in step8


@pytest.mark.parametrize("skill", GENERATORS)
def test_the_report_template_lists_rules_by_strength(skill: str) -> None:
    text = reference(skill, "final-report.md")

    assert "## Rules by strength" in text
    assert (
        "| Rule | Strength | Class | Look-alike scenarios | Look-alike estimate |"
        in text
    )


@pytest.mark.parametrize("skill", GENERATORS)
def test_research_says_constants_come_from_the_source(skill: str) -> None:
    text = reference(skill, "research-and-evidence.md")

    assert "## Constants come from the source" in text
    assert (
        "lab-only" in text
        and "Deviations" in text
        and "montimage-projects/cyberlab#78" in text
    )
