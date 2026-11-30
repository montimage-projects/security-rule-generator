"""#71 AC5: fetch_intel.py --capec lists the CAPEC attack patterns mapped to a technique."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout

import pytest
from helpers import REAL_SKILLS

SCRIPT = REAL_SKILLS / "mmt-rule-generator" / "scripts" / "fetch_intel.py"

BUNDLE = json.dumps({
    "type": "bundle",
    "objects": [
        {
            "type": "attack-pattern",
            "name": "Port Scanning",
            "external_references": [
                {"source_name": "capec", "external_id": "CAPEC-300",
                 "url": "https://capec.mitre.org/data/definitions/300.html"},
                {"source_name": "ATTACK", "external_id": "T1046",
                 "url": "https://attack.mitre.org/wiki/Technique/T1046"},
            ],
        },
        {
            "type": "attack-pattern",
            "name": "Password Brute Forcing",
            "external_references": [
                {"source_name": "capec", "external_id": "CAPEC-49",
                 "url": "https://capec.mitre.org/data/definitions/49.html"},
                {"source_name": "ATTACK", "external_id": "T1110.001",
                 "url": "https://attack.mitre.org/wiki/Technique/T1110/001"},
            ],
        },
        {
            "type": "attack-pattern",
            "name": "Brute Force",
            "external_references": [
                {"source_name": "capec", "external_id": "CAPEC-112",
                 "url": "https://capec.mitre.org/data/definitions/112.html"},
                {"source_name": "ATTACK", "external_id": "T1110",
                 "url": "https://attack.mitre.org/wiki/Technique/T1110"},
            ],
        },
        {
            "type": "attack-pattern",
            "name": "Direct Floyd",
            "external_references": [
                {"source_name": "capec", "external_id": "CAPEC-125",
                 "url": "https://capec.mitre.org/data/definitions/125.html"},
                {"source_name": "ATTACK", "external_id": "T1498.001",
                 "url": "https://attack.mitre.org/wiki/Technique/T1498/001"},
            ],
        },
        {
            "type": "attack-pattern",
            "name": "A CAPEC with no ATT&CK mapping",
            "external_references": [
                {"source_name": "capec", "external_id": "CAPEC-1",
                 "url": "https://capec.mitre.org/data/definitions/1.html"},
            ],
        },
        {"type": "course-of-action", "name": "a mitigation, never an attack pattern"},
    ],
})


def load_module():
    spec = importlib.util.spec_from_file_location("fetch_intel", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def fi():
    return load_module()


def run_cli(fi, argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err), \
         pytest.MonkeyPatch.context() as mp:
        mp.setattr(sys, "argv", argv)
        try:
            fi.main()
            code = 0
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


def test_capec_variants_are_sorted_with_id_name_url_and_matched_id(fi):
    rows = fi.capec_variants_for(BUNDLE, "T1046")

    assert rows == [("CAPEC-300", "Port Scanning",
                     "https://capec.mitre.org/data/definitions/300.html", "T1046")]


def test_a_subtechnique_also_inherits_its_parent_mappings(fi):
    rows = fi.capec_variants_for(BUNDLE, "T1110.001")

    assert [(r[0], r[3]) for r in rows] == [("CAPEC-49", "T1110.001"), ("CAPEC-112", "T1110")]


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


def test_capec_with_no_mapping_points_at_mapped_subtechniques(fi, tmp_path, monkeypatch):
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

    code, out, _ = run_cli(fi, ["fetch_intel.py", "T1046", "--capec", "--bundle", str(bundle)])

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

    code, _, err = run_cli(fi, ["fetch_intel.py", "T1046", "--capec", "--bundle",
                              str(tmp_path / "no-such.json")])
    assert code == 3
    assert "could not fetch T1046" in err


def test_capec_network_failure_exits_3_like_any_fetch(fi, monkeypatch):
    monkeypatch.setenv("FETCH_INTEL_CAPEC_URL", "file:///nonexistent/stix-capec.json")

    code, out, err = run_cli(fi, ["fetch_intel.py", "T1046", "--capec"])

    assert code == 3
    assert "could not fetch T1046" in err
    assert "CAPEC-300" not in out


def test_capec_rejects_non_technique_ids(fi):
    code, _, _ = run_cli(fi, ["fetch_intel.py", "CVE-2021-44228", "--capec"])

    assert code == 1


def test_usage_errors_exit_1(fi):
    for argv in (["fetch_intel.py", "--capec"], ["fetch_intel.py", "--bogus"], ["fetch_intel.py"]):
        code, _, _ = run_cli(fi, argv)

        assert code == 1, argv
