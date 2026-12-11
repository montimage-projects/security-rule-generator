"""#71 AC5: fetch_intel.py --capec lists the CAPEC attack patterns mapped to a technique.

#87: every skill ships the same fetch_intel.py, and a CVE with --capec lists the CAPEC attack patterns
linked to the CVE's CWE ids. Every case runs against each of the six copies.
"""

from __future__ import annotations

import importlib.util
import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout

import pytest
from helpers import REAL_SKILLS

SKILLS = (
    "mmt-rule-generator",
    "mmt-rule-review",
    "snort-rule-generator",
    "snort-to-mmt-rule",
    "suricata-rule-generator",
    "suricata-to-mmt-rule",
)

BUNDLE = json.dumps(
    {
        "type": "bundle",
        "objects": [
            {
                "type": "attack-pattern",
                "name": "Port Scanning",
                "external_references": [
                    {
                        "source_name": "capec",
                        "external_id": "CAPEC-300",
                        "url": "https://capec.mitre.org/data/definitions/300.html",
                    },
                    {
                        "source_name": "ATTACK",
                        "external_id": "T1046",
                        "url": "https://attack.mitre.org/wiki/Technique/T1046",
                    },
                ],
            },
            {
                "type": "attack-pattern",
                "name": "Password Brute Forcing",
                "external_references": [
                    {
                        "source_name": "capec",
                        "external_id": "CAPEC-49",
                        "url": "https://capec.mitre.org/data/definitions/49.html",
                    },
                    {
                        "source_name": "ATTACK",
                        "external_id": "T1110.001",
                        "url": "https://attack.mitre.org/wiki/Technique/T1110/001",
                    },
                    {
                        "source_name": "cwe",
                        "external_id": "CWE-521",
                        "url": "http://cwe.mitre.org/data/definitions/521.html",
                    },
                    {
                        "source_name": "cwe",
                        "external_id": "CWE-307",
                        "url": "http://cwe.mitre.org/data/definitions/307.html",
                    },
                ],
            },
            {
                "type": "attack-pattern",
                "name": "Brute Force",
                "external_references": [
                    {
                        "source_name": "capec",
                        "external_id": "CAPEC-112",
                        "url": "https://capec.mitre.org/data/definitions/112.html",
                    },
                    {
                        "source_name": "ATTACK",
                        "external_id": "T1110",
                        "url": "https://attack.mitre.org/wiki/Technique/T1110",
                    },
                    {
                        "source_name": "cwe",
                        "external_id": "CWE-307",
                        "url": "http://cwe.mitre.org/data/definitions/307.html",
                    },
                ],
            },
            {
                "type": "attack-pattern",
                "name": "Direct Floyd",
                "external_references": [
                    {
                        "source_name": "capec",
                        "external_id": "CAPEC-125",
                        "url": "https://capec.mitre.org/data/definitions/125.html",
                    },
                    {
                        "source_name": "ATTACK",
                        "external_id": "T1498.001",
                        "url": "https://attack.mitre.org/wiki/Technique/T1498/001",
                    },
                ],
            },
            {
                "type": "attack-pattern",
                "name": "A CAPEC with no ATT&CK mapping",
                "external_references": [
                    {
                        "source_name": "capec",
                        "external_id": "CAPEC-1",
                        "url": "https://capec.mitre.org/data/definitions/1.html",
                    },
                    {
                        "source_name": "cwe",
                        "external_id": "CWE-276",
                        "url": "http://cwe.mitre.org/data/definitions/276.html",
                    },
                ],
            },
            {
                "type": "course-of-action",
                "name": "a mitigation, never an attack pattern",
                "external_references": [
                    {"source_name": "cwe", "external_id": "CWE-307"}
                ],
            },
        ],
    }
)


def load_module(skill):
    script = REAL_SKILLS / skill / "scripts" / "fetch_intel.py"
    spec = importlib.util.spec_from_file_location(
        f"fetch_intel_{skill.replace('-', '_')}", script
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


@pytest.fixture(params=SKILLS)
def fi(request):
    return load_module(request.param)


def run_cli(fi, argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err), pytest.MonkeyPatch.context() as mp:
        mp.setattr(sys, "argv", argv)
        try:
            fi.main()
            code = 0
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


def test_capec_variants_are_sorted_with_id_name_url_and_matched_id(fi):
    rows = fi.capec_variants_for(BUNDLE, "T1046")

    assert rows == [
        (
            "CAPEC-300",
            "Port Scanning",
            "https://capec.mitre.org/data/definitions/300.html",
            "T1046",
        )
    ]


def test_a_subtechnique_also_inherits_its_parent_mappings(fi):
    rows = fi.capec_variants_for(BUNDLE, "T1110.001")

    assert [(r[0], r[3]) for r in rows] == [
        ("CAPEC-49", "T1110.001"),
        ("CAPEC-112", "T1110"),
    ]


def test_a_technique_with_no_mapping_gives_an_empty_list(fi):
    assert fi.capec_variants_for(BUNDLE, "T1498") == []


def test_only_fetched_mappings_are_listed(fi):
    rows = fi.capec_variants_for(BUNDLE, "T1499")

    assert "CAPEC-1" not in [r[0] for r in rows]


def test_capec_output_lists_variants_and_cites_the_bundle(fi, tmp_path, monkeypatch):
    bundle = tmp_path / "stix-capec.json"
    bundle.write_text(BUNDLE, encoding="utf-8")
    monkeypatch.setenv("FETCH_INTEL_CAPEC_URL", f"file://{bundle}")

    code, out, _ = run_cli(fi, ["fetch_intel.py", "T1110.001", "--capec"])

    assert code == 0
    assert "CAPEC-49 Password Brute Forcing" in out
    assert "CAPEC-112 Brute Force" in out
    assert "capec.mitre.org/data/definitions/49.html" in out
    assert f"Source: file://{bundle}" in out


def test_a_parent_fallback_row_is_labelled(fi, tmp_path, monkeypatch):
    bundle = tmp_path / "stix-capec.json"
    bundle.write_text(BUNDLE, encoding="utf-8")
    monkeypatch.setenv("FETCH_INTEL_CAPEC_URL", f"file://{bundle}")

    code, out, _ = run_cli(fi, ["fetch_intel.py", "T1110.001", "--capec"])

    assert code == 0
    direct = next(l for l in out.splitlines() if "CAPEC-49" in l)
    inherited = next(l for l in out.splitlines() if "CAPEC-112" in l)
    assert "(via parent T1110)" in inherited
    assert "(via parent" not in direct


def test_capec_with_no_mapping_points_at_mapped_subtechniques(
    fi, tmp_path, monkeypatch
):
    bundle = tmp_path / "stix-capec.json"
    bundle.write_text(BUNDLE, encoding="utf-8")
    monkeypatch.setenv("FETCH_INTEL_CAPEC_URL", f"file://{bundle}")

    code, out, _ = run_cli(fi, ["fetch_intel.py", "T1498", "--capec"])

    assert code == 0
    assert "no CAPEC attack pattern maps to T1498" in out
    assert "sub-techniques T1498.001 have mappings" in out


def test_capec_bundle_flag_reads_a_local_bundle(fi, tmp_path):
    bundle = tmp_path / "stix-capec.json"
    bundle.write_text(BUNDLE, encoding="utf-8")

    code, out, _ = run_cli(
        fi, ["fetch_intel.py", "T1046", "--capec", "--bundle", str(bundle)]
    )

    assert code == 0
    assert "CAPEC-300 Port Scanning" in out
    assert f"Source: {bundle}" in out


def test_capec_bundle_flag_errors(fi, tmp_path):
    bundle = tmp_path / "stix-capec.json"
    bundle.write_text(BUNDLE, encoding="utf-8")

    code, _, err = run_cli(fi, ["fetch_intel.py", "T1046", "--bundle", str(bundle)])
    assert code == 1
    assert "--bundle only applies to --capec" in err

    code, _, err = run_cli(fi, ["fetch_intel.py", "T1046", "--capec", "--bundle"])
    assert code == 1
    assert "--bundle needs a path" in err

    code, _, err = run_cli(
        fi,
        [
            "fetch_intel.py",
            "T1046",
            "--capec",
            "--bundle",
            str(tmp_path / "no-such.json"),
        ],
    )
    assert code == 3
    assert "could not fetch T1046" in err


def test_capec_network_failure_exits_3_like_any_fetch(fi, monkeypatch):
    monkeypatch.setenv("FETCH_INTEL_CAPEC_URL", "file:///nonexistent/stix-capec.json")

    code, out, err = run_cli(fi, ["fetch_intel.py", "T1046", "--capec"])

    assert code == 3
    assert "could not fetch T1046" in err
    assert "CAPEC-300" not in out


def test_capec_rejects_ids_that_are_neither_a_technique_nor_a_cve(fi):
    code, _, err = run_cli(fi, ["fetch_intel.py", "CAPEC-300", "--capec"])

    assert code == 1
    assert (
        "--capec applies to an ATT&CK technique id (T1234 or T1234.001) or a CVE id"
        in err
    )


def test_usage_errors_exit_1(fi):
    for argv in (
        ["fetch_intel.py", "--capec"],
        ["fetch_intel.py", "--bogus"],
        ["fetch_intel.py"],
    ):
        code, _, _ = run_cli(fi, argv)

        assert code == 1, argv


def test_help_prints_the_usage_and_exits_0(fi):
    for flag in ("-h", "--help"):
        code, out, _ = run_cli(fi, ["fetch_intel.py", flag])

        assert code == 0, flag
        assert "fetch_intel.py CVE-2021-44228 --capec" in out


@pytest.mark.parametrize("skill", SKILLS)
def test_the_user_agent_names_the_skill_the_copy_runs_from(skill):
    assert load_module(skill).UA["User-Agent"].startswith(f"{skill}/1.0 ")


# --- #87: CVE -> CWE -> CAPEC ----------------------------------------------------------------------


def cve_program(cid, problem_types, adp_problem_types=None):
    """A cveawg.mitre.org record of the real shape, reduced to the fields fetch_intel.py reads."""
    record = {
        "containers": {
            "cna": {
                "descriptions": [
                    {"lang": "en", "value": f"{cid} lets an attacker guess passwords."}
                ],
                "problemTypes": [{"descriptions": problem_types}],
                "references": [{"url": "https://example.com/advisory"}],
            }
        }
    }
    if adp_problem_types is not None:
        record["containers"]["adp"] = [
            {"problemTypes": [{"descriptions": adp_problem_types}]}
        ]
    return json.dumps(record)


def nvd(cid, weaknesses):
    """An NVD API 2.0 answer of the real shape."""
    return json.dumps(
        {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": cid,
                        "descriptions": [{"lang": "en", "value": f"{cid} from NVD."}],
                        "weaknesses": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "description": [
                                    {"lang": "en", "value": w} for w in weaknesses
                                ],
                            }
                        ],
                        "metrics": {},
                        "references": [],
                    }
                }
            ]
        }
    )


CWE_307 = {
    "lang": "en",
    "type": "CWE",
    "cweId": "CWE-307",
    "description": "CWE-307 Improper Restriction of Excessive Authentication Attempts",
}


@pytest.fixture
def sources(tmp_path, monkeypatch):
    """Offline CVE Program, NVD and CAPEC sources: write(name, text) puts a file where the env points."""
    (tmp_path / "cve").mkdir()
    (tmp_path / "nvd").mkdir()
    (tmp_path / "stix-capec.json").write_text(BUNDLE, encoding="utf-8")
    monkeypatch.setenv("FETCH_INTEL_CVE_URL", f"file://{tmp_path}/cve/{{id}}.json")
    monkeypatch.setenv("FETCH_INTEL_NVD_URL", f"file://{tmp_path}/nvd/{{id}}.json")
    monkeypatch.setenv("FETCH_INTEL_CAPEC_URL", f"file://{tmp_path}/stix-capec.json")

    def write(name, text):
        (tmp_path / name).write_text(text, encoding="utf-8")

    write.root = tmp_path
    return write


def test_cwe_ids_skips_nvd_placeholders_and_sorts_numerically(fi):
    texts = [
        "CWE-79 Improper Neutralization",
        "NVD-CWE-noinfo",
        "NVD-CWE-Other",
        "CWE-20",
        "CWE-79",
    ]

    assert fi.cwe_ids(texts) == ["CWE-20", "CWE-79"]


def test_capec_for_cwes_lists_the_patterns_linked_to_any_cwe(fi):
    rows = fi.capec_for_cwes(BUNDLE, ["CWE-307", "CWE-521"])

    assert rows == [
        (
            "CAPEC-49",
            "Password Brute Forcing",
            "https://capec.mitre.org/data/definitions/49.html",
            ["CWE-307", "CWE-521"],
        ),
        (
            "CAPEC-112",
            "Brute Force",
            "https://capec.mitre.org/data/definitions/112.html",
            ["CWE-307"],
        ),
    ]
    assert fi.capec_for_cwes(BUNDLE, ["CWE-79"]) == []


def test_cve_capec_lists_linked_patterns_citing_the_record_and_the_bundle(fi, sources):
    sources("cve/CVE-2099-0001.json", cve_program("CVE-2099-0001", [CWE_307]))

    code, out, _ = run_cli(fi, ["fetch_intel.py", "cve-2099-0001", "--capec"])

    assert code == 0
    assert "## CAPEC attack patterns linked to CVE-2099-0001 through its CWE ids" in out
    assert f"Source: file://{sources.root}/cve/CVE-2099-0001.json" in out
    assert f"Source: file://{sources.root}/stix-capec.json" in out
    assert "**Weakness:** CWE-307" in out
    assert (
        "- CAPEC-49 Password Brute Forcing — https://capec.mitre.org/data/definitions/49.html (via CWE-307)"
        in out
    )
    assert (
        "- CAPEC-112 Brute Force — https://capec.mitre.org/data/definitions/112.html (via CWE-307)"
        in out
    )
    assert "CAPEC-1 " not in out
    assert "confirm each on its capec.mitre.org page" in out


def test_cve_capec_reads_a_cwe_only_an_adp_container_names(fi, sources):
    sources(
        "cve/CVE-2099-0002.json",
        cve_program(
            "CVE-2099-0002",
            [],
            [
                {
                    "lang": "en",
                    "type": "CWE",
                    "cweId": "CWE-521",
                    "description": "Weak Password Requirements",
                }
            ],
        ),
    )

    code, out, _ = run_cli(fi, ["fetch_intel.py", "CVE-2099-0002", "--capec"])

    assert code == 0
    assert "**Weakness:** CWE-521" in out
    assert "CAPEC-49 Password Brute Forcing" in out


def test_cve_capec_falls_back_to_nvd_for_the_cwe(fi, sources):
    sources(
        "cve/CVE-2099-0003.json",
        cve_program(
            "CVE-2099-0003", [{"lang": "en", "type": "text", "description": "n/a"}]
        ),
    )
    sources("nvd/CVE-2099-0003.json", nvd("CVE-2099-0003", ["CWE-307"]))

    code, out, _ = run_cli(fi, ["fetch_intel.py", "CVE-2099-0003", "--capec"])

    assert code == 0
    assert f"Source: file://{sources.root}/cve/CVE-2099-0003.json" in out
    assert f"Source: file://{sources.root}/nvd/CVE-2099-0003.json" in out
    assert "CAPEC-49 Password Brute Forcing" in out


def test_cve_capec_with_no_cwe_says_none_without_fetching_the_bundle(
    fi, sources, monkeypatch
):
    sources("cve/CVE-2099-0004.json", cve_program("CVE-2099-0004", []))
    sources(
        "nvd/CVE-2099-0004.json",
        nvd("CVE-2099-0004", ["NVD-CWE-noinfo", "NVD-CWE-Other"]),
    )
    monkeypatch.setenv("FETCH_INTEL_CAPEC_URL", "file:///nonexistent/stix-capec.json")

    code, out, err = run_cli(fi, ["fetch_intel.py", "CVE-2099-0004", "--capec"])

    assert code == 0, err
    assert "CAPEC: none — the CVE-2099-0004 record names no CWE id" in out
    assert "CAPEC-" not in out.replace("CAPEC: none", "")
    assert "stix-capec.json" not in out


def test_cve_capec_says_which_source_failed_when_it_finds_no_cwe(fi, sources):
    sources("cve/CVE-2099-0007.json", cve_program("CVE-2099-0007", []))

    code, out, err = run_cli(fi, ["fetch_intel.py", "CVE-2099-0007", "--capec"])

    assert code == 0
    assert "CAPEC: none — the CVE-2099-0007 record names no CWE id" in out
    assert err.startswith("Warning: CVE-2099-0007: NVD: ")
    assert "the CWE ids may be incomplete" in err


def test_cve_capec_with_no_linked_pattern_says_none(fi, sources):
    sources(
        "cve/CVE-2099-0005.json",
        cve_program(
            "CVE-2099-0005",
            [
                {
                    "lang": "en",
                    "type": "CWE",
                    "cweId": "CWE-79",
                    "description": "CWE-79 Improper Neutralization of Input",
                }
            ],
        ),
    )

    code, out, _ = run_cli(fi, ["fetch_intel.py", "CVE-2099-0005", "--capec"])

    assert code == 0
    assert "**Weakness:** CWE-79" in out
    assert "CAPEC: none — no CAPEC attack pattern links to CWE-79 in this bundle" in out
    assert f"Source: file://{sources.root}/stix-capec.json" in out


def test_cve_capec_reads_a_local_bundle(fi, sources, monkeypatch):
    sources("cve/CVE-2099-0001.json", cve_program("CVE-2099-0001", [CWE_307]))
    monkeypatch.setenv("FETCH_INTEL_CAPEC_URL", "file:///nonexistent/stix-capec.json")
    bundle = sources.root / "stix-capec.json"

    code, out, _ = run_cli(
        fi, ["fetch_intel.py", "CVE-2099-0001", "--capec", "--bundle", str(bundle)]
    )

    assert code == 0
    assert f"Source: {bundle}" in out
    assert "CAPEC-49 Password Brute Forcing" in out


def test_cve_capec_exits_3_when_every_cve_source_fails(fi, sources):
    code, out, err = run_cli(fi, ["fetch_intel.py", "CVE-2099-0006", "--capec"])

    assert code == 3
    assert "could not fetch CVE-2099-0006" in err
    assert "cveawg.mitre.org" in err and "NVD" in err
    assert out == ""


def test_cve_capec_exits_3_when_the_bundle_fetch_fails(fi, sources, monkeypatch):
    sources("cve/CVE-2099-0001.json", cve_program("CVE-2099-0001", [CWE_307]))
    monkeypatch.setenv("FETCH_INTEL_CAPEC_URL", "file:///nonexistent/stix-capec.json")

    code, out, err = run_cli(fi, ["fetch_intel.py", "CVE-2099-0001", "--capec"])

    assert code == 3
    assert "could not fetch CVE-2099-0001" in err
    assert "CAPEC-49" not in out


def test_a_plain_cve_lookup_reads_the_overridden_source(fi, sources):
    sources("cve/CVE-2099-0001.json", cve_program("CVE-2099-0001", [CWE_307]))

    code, out, _ = run_cli(fi, ["fetch_intel.py", "CVE-2099-0001"])

    assert code == 0
    assert "Source: https://www.cve.org/CVERecord?id=CVE-2099-0001" in out
    assert (
        "**Weakness:** CWE-307 Improper Restriction of Excessive Authentication Attempts"
        in out
    )
