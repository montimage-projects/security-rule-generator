"""score.py of the Kitsune bundle, issue #98: TPR at a fixed FPR, host-tag attribution and the swept-score ROC,
written to scores-roc.csv while scores.csv and detection.csv stay byte for byte what the first run's scorer wrote.

Inputs are synthetic KIT_EXP trees; the scripts run as the harness runs them (python3 -I, subprocess)."""

from __future__ import annotations

import csv
import gzip
import importlib.util
import itertools
import math
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "examples" / "2026-12-02-kitsune" / "evidence" / "scripts"
SCORE = SCRIPTS / "score.py"
SCORE_ALL = SCRIPTS / "score_all.sh"
REPORT = ROOT / "examples" / "2026-12-02-kitsune" / "report.md"
BASE = "096dbec"  # main before #98: the scorer of the first run
SPLIT = 5  # packets 1-4 are the train part; split_ts = 105.0

BCAST = "ff:ff:ff:ff:ff:ff"


def mac(n: int) -> str:
    return f"02:00:00:00:00:{n:02x}"


A, B, C, D, E, F = (f"10.0.0.{n}" for n in range(1, 7))

# idx ts eth_src eth_dst ip_src ip_dst proto sport dport arp_sip arp_tip, label
PACKETS = [
    ([mac(1), mac(2), A, B, "6", "40000", "80", "", ""], 0),
    ([mac(1), mac(2), A, B, "6", "40000", "80", "", ""], 0),
    ([mac(5), mac(6), E, F, "17", "5000", "53", "", ""], 0),
    ([mac(1), mac(2), A, B, "6", "40000", "80", "", ""], 0),
    ([mac(1), mac(2), A, B, "6", "40000", "80", "", ""], 1),  # 5  ts 105
    ([mac(3), mac(4), C, D, "6", "41000", "22", "", ""], 0),  # 6  ts 106
    ([mac(3), BCAST, "", "", "", "", "", C, "10.0.0.9"], 1),  # 7  ts 107, ARP
    ([mac(5), mac(6), E, F, "17", "5000", "53", "", ""], 1),  # 8  ts 108
    ([mac(7), BCAST, "", "", "", "", "", "10.0.0.7", "10.0.0.8"], 0),  # 9  ts 109, ARP
    ([mac(4), mac(3), D, C, "6", "22", "41000", "", ""], 0),  # 10 ts 110
    ([mac(5), mac(6), E, F, "17", "5000", "53", "", ""], 1),  # 11 ts 111
    ([mac(1), mac(2), A, B, "6", "40000", "80", "", ""], 1),  # 12 ts 112
]


def ts(i: int) -> float:
    return 100.0 + i


def snort_row(i: int, sid: str = "1000001") -> list[str]:
    """A Snort/Suricata-style alert raised on packet i: pkt number, ISO time, fields of that packet."""
    f = PACKETS[i - 1][0]
    return [
        str(i),
        "17/01/01-00:00:00.000000",
        sid,
        f[4],
        f[2],
        f[5],
        f[3],
        f[6],
        f[0],
        f[1],
        "",
        "",
    ]


def mmt_row(
    t: float,
    src: str = "",
    dst: str = "",
    smac: str = "",
    dmac: str = "",
    asip: str = "",
    atip: str = "",
    proto: str = "6",
) -> list[str]:
    return ["-", repr(t), "256", proto, src, "", dst, "", smac, dmac, asip, atip]


def build(
    exp: Path, alerts: dict[str, list[list[str]]], captures: tuple[str, ...] = ("cap",)
) -> Path:
    """KIT_EXP tree: captures.tsv, pkts/<cap>.tsv.gz, labels csv, out/<ruleset>/<cap>/alerts.tsv.gz."""
    (exp / "pkts").mkdir(parents=True)
    lines = ["name\tpcap\tsplit\tlabels"]
    for cap in captures:
        lab = exp / f"{cap}_labels.csv"
        lab.write_text(
            '"",x\n' + "".join(f"{i},{y}\n" for i, (_, y) in enumerate(PACKETS))
        )
        lines.append(f"{cap}\t/none.pcap\t{SPLIT}\t{lab}")
        with gzip.open(exp / "pkts" / f"{cap}.tsv.gz", "wt") as w:
            for i, (f, _) in enumerate(PACKETS, 1):
                w.write("\t".join([str(i), f"{ts(i):.6f}"] + f) + "\n")
        for rs, rows in alerts.items():
            d = exp / "out" / rs / cap
            d.mkdir(parents=True)
            with gzip.open(d / "alerts.tsv.gz", "wt") as w:
                w.writelines("\t".join(r) + "\n" for r in rows)
    (exp / "captures.tsv").write_text("\n".join(lines) + "\n")
    return exp


def run(script: Path, exp: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {"KIT_EXP": str(exp), "PATH": "/usr/bin:/bin"}
    out = subprocess.run(
        [sys.executable, "-I", str(script), *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 0, out.stderr
    return out


def roc(path: Path) -> dict[tuple[str, str], dict[str, str]]:
    with open(path) as f:
        return {(r["ruleset"], r["attribution"]): r for r in csv.DictReader(f)}


def load():
    spec = importlib.util.spec_from_file_location("kitsune_score", SCORE)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


score = load()

# Host-tag scenario: one train-part alert naming E/F (ignored), one execute-part MMT ARP alert at 106.5 naming
# sender C behind a broadcast destination MAC. Execute part: positives 5,7,8,11,12, negatives 6,9,10.
HOST_TAG = {
    "mmt": [
        mmt_row(102.5, src=E, dst=F),
        mmt_row(106.5, smac=mac(10).upper(), dmac=BCAST, asip=C, proto="arp"),
    ]
}

# Packet-numbered alerts: execute-part packets 5 and 8, train-part packet 2.
PKT = {
    "snort": [snort_row(2), snort_row(5), snort_row(8)],
    "suricata": [
        r[:8] + ["", ""] + r[10:]
        for r in (snort_row(5, "2000001"), snort_row(8, "2000001"))
    ],
}

# Swept scenario (--window 2): a train-part alert naming A/B, then A/B at 105 and 106, E/F at 107.5, D at 109.5.
SWEPT = {
    "mmt": [
        mmt_row(104.5, src=A, dst=B),
        mmt_row(105.0, src=A, dst=B),
        mmt_row(106.0, src=A, dst=B),
        mmt_row(107.5, src=E, dst=F),
        mmt_row(109.5, src=D, dst="10.0.0.99"),
    ]
}


def test_host_tag_ignores_train_alerts_broadcast_and_earlier_packets(
    tmp_path: Path,
) -> None:
    exp = build(tmp_path / "exp", HOST_TAG)
    run(SCORE, exp)
    row = roc(exp / "scores-roc.csv")[("mmt", "host-tag")]
    # 7 (ARP sender C, after the tag) is the only hit among positives; 10 (to C) is a false positive;
    # 6 (from C, before the tag) and 9 (broadcast destination MAC) stay clean; E/F of the train alert never tag.
    assert [row[k] for k in ("tp", "fn", "fp", "tn")] == ["1", "4", "1", "2"]
    assert (row["tpr"], row["fpr"]) == ("0.200000", "0.333333")
    assert (row["tpr_at_fpr0"], row["tpr_at_fpr0001"]) == ("0.000000", "0.000000")


def test_packet_numbered_alerts_tag_hosts_and_fill_step_tpr_at_fpr(
    tmp_path: Path,
) -> None:
    exp = build(tmp_path / "exp", PKT)
    run(SCORE, exp)
    rows = roc(exp / "scores-roc.csv")
    for rs in ("snort", "suricata"):
        tag = rows[(rs, "host-tag")]
        assert [tag[k] for k in ("tp", "fn", "fp", "tn")] == ["4", "1", "0", "3"]
        assert (tag["tpr_at_fpr0"], tag["tpr_at_fpr0001"]) == ("0.800000", "0.800000")
        pkt = rows[(rs, "pkt")]
        assert [pkt[k] for k in ("tp", "fn", "fp", "tn")] == ["2", "3", "0", "3"]
        assert (pkt["tpr_at_fpr0"], pkt["tpr_at_fpr0001"]) == ("0.400000", "0.400000")
        assert (pkt["swept_auc"], pkt["swept_tpr_at_fpr0"]) == ("", "")
        # swept scores: positives 5,8,11,12 -> 1, 7 -> 0; negatives 0,0,0: (12 + 0.5 * 3) / 15
        assert (
            tag["swept_auc"],
            tag["swept_tpr_at_fpr0"],
            tag["swept_tpr_at_fpr0001"],
        ) == ("0.90000", "0.800000", "0.800000")
    assert ("mmt", "pkt") not in rows


def test_swept_score_is_causal_windowed_and_counts_each_alert_once(
    tmp_path: Path,
) -> None:
    exp = build(tmp_path / "exp", SWEPT)
    run(SCORE, exp, "--window", "2")
    row = roc(exp / "scores-roc.csv")[("mmt", "host-tag")]
    # positives 5 -> 1 (the A/B alert at 105 once; 104.5 is train, 106 is later), 8 -> 1, 7, 11, 12 -> 0;
    # negatives 10 -> 1 (D at 109.5), 6, 9 -> 0.  AUC = (4 + 0.5 * 8) / 15; no threshold reaches FPR 0 with TPR > 0.
    assert row["swept_auc"] == "0.53333"
    assert (row["swept_tpr_at_fpr0"], row["swept_tpr_at_fpr0001"]) == (
        "0.000000",
        "0.000000",
    )
    assert row["window_s"] == "2.0"


@pytest.mark.parametrize(
    ("counts", "bound", "expected"),
    [
        ((5, 5, 0, 10), (0, 1), 0.5),
        ((5, 5, 1, 10**9), (0, 1), 0.0),
        ((5, 5, 1, 999), (1, 1000), 0.5),  # FPR exactly 0.001
        ((5, 5, 3, 2997), (1, 1000), 0.5),  # 0.001 again, where float division rounds
        ((5, 5, 2, 999), (1, 1000), 0.0),
    ],
)
def test_step_tpr_at_fpr_bounds(
    counts: tuple[int, int, int, int], bound: tuple[int, int], expected: float
) -> None:
    assert score.step_tpr_at(*counts, bound) == expected


@pytest.mark.parametrize("counts", [(0, 0, 1, 1), (1, 1, 0, 0)])
def test_step_tpr_at_fpr_is_nan_without_positives_or_negatives(
    counts: tuple[int, int, int, int],
) -> None:
    assert math.isnan(score.step_tpr_at(*counts, (1, 1000)))


def test_hosts_drop_group_and_empty_addresses() -> None:
    kept = score.hosts(
        "10.0.0.1",
        "02:00:00:00:00:0A",
        BCAST,
        "01:00:5e:7f:ff:fa",
        "00:00:00:00:00:00",
        "239.255.255.250",
        "255.255.255.255",
        "ff02::c",
        "fe80::1",
        "0.0.0.0",
        "::",
        "-",
        "",
        None,
    )
    assert kept == {"10.0.0.1", "02:00:00:00:00:0a", "fe80::1"}


small = st.lists(st.integers(0, 4), min_size=1, max_size=12)


def hist(xs: list[int]) -> dict[int, int]:
    return {k: xs.count(k) for k in set(xs)}


@given(small, small)
def test_mann_whitney_auc_matches_pairwise_count(
    pos: list[int], neg: list[int]
) -> None:
    wins = sum(
        1.0 if p > n else 0.5 if p == n else 0.0 for p, n in itertools.product(pos, neg)
    )
    assert score.mw_auc(hist(pos), hist(neg)) == pytest.approx(
        wins / (len(pos) * len(neg))
    )


@given(small, st.lists(st.integers(0, 4), min_size=1, max_size=1500))
def test_swept_tpr_at_fpr_is_best_threshold_within_bound(
    pos: list[int], neg: list[int]
) -> None:
    for bound in ((0, 1), (1, 1000)):
        best = max(
            sum(p >= k for p in pos) / len(pos)
            for k in [*range(6), math.inf]
            if sum(n >= k for n in neg) * bound[1] <= bound[0] * len(neg)
        )
        assert score.swept_tpr_at(hist(pos), hist(neg), bound) == best


def test_auc_helpers_are_nan_without_both_classes() -> None:
    assert math.isnan(score.mw_auc({1: 2}, {}))
    assert math.isnan(score.swept_tpr_at({}, {0: 3}, (0, 1)))


def baseline(tmp_path: Path) -> Path:
    path = tmp_path / "score_base.py"
    got = subprocess.run(
        ["git", "-C", str(ROOT), "show", f"{BASE}:{SCORE.relative_to(ROOT)}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if got.returncode:
        pytest.skip(f"base revision {BASE} not in this clone")
    path.write_text(got.stdout)
    return path


# Every scorer path: packet-numbered rows (one past the packet table), MMT rows with and without ports and an
# MMT row whose timestamp is not a number (skipped).
ALL = {
    **PKT,
    "snort": PKT["snort"] + [["99", *snort_row(5)[1:]]],
    "mmt": HOST_TAG["mmt"]
    + SWEPT["mmt"]
    + [
        ["-", "107.2", "260", "6", A, "40000", B, "80", mac(1), mac(2), "", ""],
        ["-", "2017-01-01T00:00:00", "256", "6", C, "", D, "", "", "", "", ""],
    ],
    "et-suricata": PKT["suricata"],
}


@pytest.mark.parametrize("only", [None, "cap"])
def test_scores_and_detection_match_the_first_run_scorer(
    tmp_path: Path, only: str | None
) -> None:
    old_exp = build(tmp_path / "old", ALL)
    new_exp = build(tmp_path / "new", ALL)
    args = ("--only", only) if only else ()
    run(baseline(tmp_path), old_exp, *args)
    run(SCORE, new_exp, "--outdir", str(tmp_path / "res"), *args)
    names = (
        [f"score-parts/{only}.out.{k}.csv" for k in ("scores", "detection")]
        if only
        else ["scores.csv", "detection.csv"]
    )
    for name in names:
        assert (tmp_path / "res" / name).read_bytes() == (
            old_exp / name
        ).read_bytes(), name
    assert not (new_exp / names[0]).exists()  # --outdir takes every output
    roc_name = f"score-parts/{only}.out.roc.csv" if only else "scores-roc.csv"
    assert (
        (tmp_path / "res" / roc_name)
        .read_text()
        .splitlines()[0]
        .startswith("capture,ruleset,attribution,tp,")
    )


@pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("python3") is None,
    reason="needs bash and python3",
)
def test_score_all_merges_roc_parts_into_outdir(tmp_path: Path) -> None:
    exp = build(tmp_path / "exp", ALL, captures=("cap_a", "cap_b"))
    out = tmp_path / "res"
    got = subprocess.run(
        ["bash", str(SCORE_ALL), "--outdir", str(out)],
        env={
            "KIT_EXP": str(exp),
            "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
            "PAR": "2",
            "HOME": str(tmp_path),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert got.returncode == 0, got.stderr
    lines = (out / "scores-roc.csv").read_text().splitlines()
    assert lines[0].startswith("capture,ruleset,attribution,")
    assert sum(line.startswith("capture,") for line in lines) == 1
    assert {line.split(",")[0] for line in lines[1:]} == {"cap_a", "cap_b"}
    assert (
        len(lines) == 1 + 2 * 15
    )  # per capture: mmt strict/pair/host-tag; snort, suricata, et-suricata pkt/strict/pair/host-tag
    assert not (exp / "scores-roc.csv").exists()


def test_definitions_are_documented_in_scorer_and_report() -> None:
    doc = score.__doc__ or ""
    for term in (
        "step TPR@FPR",
        "tpr_at_fpr0001",
        "host-tag",
        "broadcast",
        "swept score",
        "[t - WINDOW, t]",
        "Mann-Whitney",
        "swept TPR@FPR",
        "(TPR + 1 - FPR) / 2",
        "scores-roc.csv",
    ):
        assert term in doc, term
    text = REPORT.read_text()
    section = text.split(
        "TPR at fixed FPR, host-tag and swept ROC (added after the first run, 2026-12-05)",
        1,
    )
    assert len(section) == 2
    body = section[1].split("\n### ", 1)[0]
    for term in (
        "TPR@FPR",
        "host-tag",
        "Mann-Whitney",
        "swept",
        "1802.09089",
        "Measured on 2026-12-05",
    ):
        assert term in body, term
    assert "<!-- issue-98: measured table -->" not in body


ATTACK_NAMES = {
    "arp_mitm": "ARP MitM",
    "fuzzing": "Fuzzing",
    "mirai": "Mirai",
    "os_scan": "OS Scan",
    "ssdp_flood": "SSDP Flood",
    "ssl_renegotiation": "SSL Renegotiation",
    "syn_dos": "SYN DoS",
    "video_injection": "Video Injection",
    "active_wiretap": "Active Wiretap",
}


def test_report_swept_table_matches_scores_roc_csv():
    """AC2: the measured swept-AUC cells are the committed scores-roc.csv values."""
    rows = list(csv.DictReader((REPORT.parent / "evidence" / "scores-roc.csv").open()))
    text = REPORT.read_text()
    table = text.split("**Swept score**, on the host-tag row.", 1)[1].split("\n\n", 2)[
        1
    ]
    lines = {
        ln.split("|")[1].strip(): ln for ln in table.splitlines() if ln.startswith("| ")
    }
    rulesets = ["snort", "suricata", "mmt", "et-suricata"]
    for cap, name in ATTACK_NAMES.items():
        cells = [c.strip() for c in lines[name].split("|")[2:-1]]
        for rs, cell in zip(rulesets, cells):
            (r,) = [
                x
                for x in rows
                if x["capture"] == cap
                and x["ruleset"] == rs
                and x["attribution"] == "host-tag"
            ]
            assert cell.startswith(f"**{float(r['swept_auc']):.3f}**"), (cap, rs, cell)
