"""Property test for baa1bac (#35/#36): next_rule_id.sh counts ids registered under check/.

Bug: used ids came only from rules/*.xml property_id values, so an id registered only by a
check/pcap/<id>.* or check/expect/<id>.* file was reported FREE and could be handed out again.
Property (the script's header documents it): with U = the rules/*.xml property_id values plus the
numeric prefixes of the check/pcap and check/expect file names, the script prints max(U) + 1 with no
argument, and --check X exits 2 exactly when X is in U (FREE X and exit 0 otherwise).
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

from hypothesis import example, given, settings
from hypothesis import strategies as st

SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "skills"
    / "mmt-rule-generator"
    / "scripts"
    / "next_rule_id.sh"
)

ids = st.integers(1, 400)


def _repo(root: Path, xml_ids, pcap_ids, expect_ids) -> None:
    (root / "rules").mkdir()
    (root / "check" / "pcap").mkdir(parents=True)
    (root / "check" / "expect").mkdir(parents=True)
    for i in xml_ids:
        (root / "rules" / f"{i}.r{i}.xml").write_text(
            f'<beginning><property property_id="{i}" type_property="ATTACK"/></beginning>\n'
        )
    for i in pcap_ids:
        (root / "check" / "pcap" / f"{i}.t{i}.pcap").write_bytes(b"")
    for i in expect_ids:
        (root / "check" / "expect" / f"{i}.t{i}.csv").write_text("")


def _run(root: Path, *args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, MMT_SEC_REPO=str(root))
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )


@settings(max_examples=40, derandomize=True, deadline=None)
@given(
    st.sets(ids, min_size=1, max_size=5),
    st.sets(ids, max_size=4),
    st.sets(ids, max_size=4),
    ids,
)
@example({1}, {250}, set(), 250)
def test_ids_in_check_are_taken(xml_ids, pcap_ids, expect_ids, probe):
    used = xml_ids | pcap_ids | expect_ids
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _repo(root, xml_ids, pcap_ids, expect_ids)
        nxt = _run(root)
        assert nxt.returncode == 0, nxt.stderr
        assert nxt.stdout.strip() == str(max(used) + 1)
        chk = _run(root, "--check", str(probe))
        if probe in used:
            assert chk.returncode == 2 and chk.stdout.startswith(f"TAKEN {probe}"), (
                chk.returncode,
                chk.stdout,
            )
        else:
            assert chk.returncode == 0 and chk.stdout.strip() == f"FREE {probe}", (
                chk.returncode,
                chk.stdout,
            )
