"""run_one.sh of the CIC-IDS2017 harness, issue #121: the vars= line each ruleset writes to its status file.

The mmt lane passes no variables to mmt_sec_standalone, so its status must not claim HOME_NET (report.md section 2.3).
The test runs only run_one.sh's vars case block in bash, with stand-in values, so no engine or MMT library is needed."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

BUNDLE = Path(__file__).resolve().parents[1] / "examples" / "2026-12-03-cic-ids2017"
RUN_ONE = BUNDLE / "evidence" / "scripts" / "run_one.sh"
HOME = "192.168.10.0/24"

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None, reason="bash not installed"
)


def vars_block() -> str:
    """The lines from SUR_VARS=( through the first esac: the case that writes vars= to the status."""
    text = RUN_ONE.read_text()
    m = re.search(r"^SUR_VARS=\(.*?^esac$", text, re.DOTALL | re.MULTILINE)
    assert m, "vars case block not found in run_one.sh"
    return m.group(0)


def vars_line(rs: str, tmp_path: Path) -> str:
    st = tmp_path / f"status-{rs}"
    script = (
        "set -u\n"
        f"CIC_HOME_NET='{HOME}'\n"
        "SNORT_VARS_LUA=\"EXTERNAL_NET='!$CIC_HOME_NET'\"\n"
        f"rs='{rs}'; base=\"$rs\"; st='{st}'\n" + vars_block() + "\n"
    )
    subprocess.run(["bash", "-c", script], check=True)
    lines = [ln for ln in st.read_text().splitlines() if ln.startswith("vars=")]
    assert len(lines) == 1, lines
    return lines[0]


def test_mmt_writes_no_home_net(tmp_path: Path) -> None:
    line = vars_line("mmt", tmp_path)
    assert line == "vars=none (MMT takes no HOME_NET)"
    assert HOME not in line


@pytest.mark.parametrize(
    "rs",
    ["snort", "suricata", "et-suricata", "et-snort3", "community-snort3", "et-snort2"],
)
def test_snort_suricata_lanes_keep_home_net(rs: str, tmp_path: Path) -> None:
    assert vars_line(rs, tmp_path) == f"vars=HOME_NET={HOME},EXTERNAL_NET=!HOME_NET"


def test_variants_unchanged(tmp_path: Path) -> None:
    assert (
        vars_line("et-suricata-extany", tmp_path)
        == f"vars=HOME_NET={HOME},EXTERNAL_NET=any"
    )
    assert vars_line("snort-lab", tmp_path) == "vars=lab(any,any)"
    assert vars_line("suricata-lab", tmp_path) == "vars=lab(any,any)"


def test_committed_mmt_status_agrees_with_report() -> None:
    status = (BUNDLE / "evidence" / "runs" / "mmt" / "status").read_text()
    assert "vars=none (MMT takes no HOME_NET)" in status.splitlines()
    assert "HOME_NET=" not in status
    assert "MMT has no HOME_NET" in (BUNDLE / "report.md").read_text()


def test_header_comment_scopes_home_net_to_snort_suricata() -> None:
    header = [
        ln for ln in RUN_ONE.read_text().splitlines()[:16] if ln.startswith("# Vars")
    ]
    assert header == [
        "# Vars (Snort and Suricata lanes only): baselines and ours use HOME_NET=$CIC_HOME_NET, EXTERNAL_NET=!$HOME_NET."
    ]
