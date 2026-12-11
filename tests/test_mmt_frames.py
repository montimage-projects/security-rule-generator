"""mmt_frames.py and alerts.py (mmt) of the CIC-IDS2017 harness, issue #120: tuples rebuilt from the pcap frame
named by each MMT event's counter, the timestamp guard, the status line and the per-event side table.

Pcaps are built byte by byte with struct; both scripts run as the harness runs them (python3 -I, subprocess)."""

from __future__ import annotations

import gzip
import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = (
    Path(__file__).resolve().parents[1]
    / "examples"
    / "2026-12-03-cic-ids2017"
    / "evidence"
    / "scripts"
)
MMT_FRAMES = SCRIPTS / "mmt_frames.py"
ALERTS = SCRIPTS / "alerts.py"

SEC = 1796292418
MAC_A, MAC_B = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")


# ---- packet builders ---------------------------------------------------------------------------------------------


def ip4(a: str) -> bytes:
    return bytes(int(x) for x in a.split("."))


def ipv4(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    return (
        struct.pack(
            ">BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(payload),
            1,
            0,
            64,
            proto,
            0,
            ip4(src),
            ip4(dst),
        )
        + payload
    )


def tcp(sport: int, dport: int) -> bytes:
    return struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x02, 65535, 0, 0)


def udp(sport: int, dport: int) -> bytes:
    return struct.pack(">HHHH", sport, dport, 8, 0)


def icmp() -> bytes:
    return struct.pack(">BBHHH", 8, 0, 0, 1, 1)


def eth(ethertype: int, payload: bytes, vlan: int | None = None) -> bytes:
    tag = struct.pack(">HH", 0x8100, vlan) if vlan is not None else b""
    return MAC_B + MAC_A + tag + struct.pack(">H", ethertype) + payload


def arp(sender: str, target: str) -> bytes:
    return struct.pack(
        ">HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, MAC_A, ip4(sender), b"\0" * 6, ip4(target)
    )


def sll(ethertype: int, payload: bytes) -> bytes:
    return struct.pack(">HHH8sH", 0, 1, 6, MAC_A + b"\0\0", ethertype) + payload


TCP_FRAME = eth(0x0800, ipv4("10.0.0.1", "10.0.0.2", 6, tcp(40000, 80)))


# ---- capture writers ---------------------------------------------------------------------------------------------


def pcap(
    path: Path,
    frames: list[tuple[int, int, bytes]],
    link: int = 1,
    nsec: bool = False,
    en: str = "<",
) -> Path:
    """frames: (sec, usec or nsec, data)."""
    magic = 0xA1B23C4D if nsec else 0xA1B2C3D4
    out = struct.pack(en + "IHHiIII", magic, 2, 4, 0, 0, 65535, link)
    for s, frac, data in frames:
        out += struct.pack(en + "IIII", s, frac, len(data), len(data)) + data
    path.write_bytes(out)
    return path


def block(bt: int, body: bytes) -> bytes:
    body += b"\0" * (-len(body) % 4)
    n = len(body) + 12
    return struct.pack("<II", bt, n) + body + struct.pack("<I", n)


def shb() -> bytes:
    return block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))


def idb(link: int = 1, tsresol: int | None = None) -> bytes:
    opts = b""
    if tsresol is not None:
        opts = struct.pack("<HHB3x", 9, 1, tsresol) + struct.pack("<HH", 0, 0)
    return block(1, struct.pack("<HHI", link, 0, 65535) + opts)


def epb(units: int, data: bytes, iface: int = 0) -> bytes:
    return block(
        6,
        struct.pack(
            "<IIIII", iface, units >> 32, units & 0xFFFFFFFF, len(data), len(data)
        )
        + data,
    )


def pcapng(
    path: Path,
    frames: list[tuple[int, bytes]],
    tsresol: int | None = None,
    sections: int = 1,
) -> Path:
    """frames: (timestamp in interface units, data)."""
    out = b""
    for _ in range(sections):
        out += shb() + idb(1, tsresol) + b"".join(epb(u, d) for u, d in frames)
    path.write_bytes(out)
    return path


# ---- MMT csv lines -----------------------------------------------------------------------------------------------


def event(ts: str, counter: int, attrs: list) -> str:
    return f'{{"timestamp":{ts},"counter":{counter},"attributes":{json.dumps(attrs, separators=(",", ":"))}}}'


def mmt_line(pid: int, events: list[str], desc: str = "demo rule") -> str:
    """One mmt_sec_standalone alert line: <proto>,0,"",<ts>,<prop_id>,"detected","<type>","<desc>",{events}."""
    body = ",".join(f'"event_{i}":{e}' for i, e in enumerate(events, 1))
    return f'10,0,"",{SEC},{pid},"detected","attack","{desc}",{{{body}}}\n'


def ts(sec: int, usec: int) -> str:
    return f"{sec}.{usec:06d}"


def run(*args: object) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", *map(str, args)],
        capture_output=True,
        text=True,
        check=False,
    )


def frames_of(tmp_path: Path, cap: Path, lines: list[str], status: bool = True):
    """Run mmt_frames.py; -> (process, list of output payloads, parsed status dict or None)."""
    inp, outp, st = (
        tmp_path / "mmt.csv",
        tmp_path / "mmt.frames.csv",
        tmp_path / "status",
    )
    inp.write_text("".join(lines))
    extra = ["--status", st] if status else []
    p = run(MMT_FRAMES, *extra, cap, inp, outp)
    out = []
    if outp.exists():
        for ln in outp.read_text(encoding="utf-8").split(
            "\n"
        ):  # LF only, as the scripts read it
            if '"detected"' in ln:
                out.append(json.loads(ln[ln.find(",{") + 1 :]))
    stat = None
    if st.exists():
        rows = st.read_text().splitlines()
        assert len(rows) == 1
        stat = dict(
            kv.split("=", 1) for kv in rows[0].split("\t")
        )  # score.py's status grammar
    return p, out, stat


def one_frame(
    tmp_path: Path, data: bytes, link: int = 1, attrs: list | None = None
) -> dict:
    cap = pcap(tmp_path / "t.pcap", [(SEC, 350666, data)], link=link)
    p, out, st = frames_of(
        tmp_path, cap, [mmt_line(292, [event(ts(SEC, 350666), 1, attrs or [])])]
    )
    assert p.returncode == 0, p.stderr
    assert st["tuple_source"] == "pcap_frame"
    return out[0]["_frame"]


# ---- link layers and protocols -----------------------------------------------------------------------------------


def test_tcp_frame_fills_both_ports_when_alert_printed_one(tmp_path: Path) -> None:
    fr = one_frame(
        tmp_path, TCP_FRAME, attrs=[["ip.src", "10.0.0.1"], ["tcp.dest_port", 80]]
    )
    assert fr == {
        "timestamp": float(ts(SEC, 350666)),
        "counter": 1,
        "layer": "l4",
        "proto": 6,
        "src": "10.0.0.1",
        "sport": "40000",
        "dst": "10.0.0.2",
        "dport": "80",
    }


def test_udp(tmp_path: Path) -> None:
    fr = one_frame(
        tmp_path, eth(0x0800, ipv4("10.0.0.3", "10.0.0.53", 17, udp(5353, 53)))
    )
    assert (
        fr["layer"],
        fr["proto"],
        fr["src"],
        fr["sport"],
        fr["dst"],
        fr["dport"],
    ) == ("l4", 17, "10.0.0.3", "5353", "10.0.0.53", "53")


def test_icmp_is_l3_without_ports(tmp_path: Path) -> None:
    fr = one_frame(tmp_path, eth(0x0800, ipv4("10.0.0.1", "10.0.0.9", 1, icmp())))
    assert (
        fr["layer"],
        fr["proto"],
        fr["src"],
        fr["sport"],
        fr["dst"],
        fr["dport"],
    ) == ("l3", 1, "10.0.0.1", "", "10.0.0.9", "")


def test_arp_is_l2_with_sender_and_target_ips(tmp_path: Path) -> None:
    fr = one_frame(tmp_path, eth(0x0806, arp("192.168.10.5", "192.168.10.1")))
    assert (fr["layer"], fr["src"], fr["dst"], fr["sport"]) == (
        "l2",
        "192.168.10.5",
        "192.168.10.1",
        "",
    )


def test_non_ip_ethertype_is_l2_with_macs(tmp_path: Path) -> None:
    fr = one_frame(tmp_path, eth(0x88CC, b"\0" * 32))  # LLDP
    assert (fr["layer"], fr["src"], fr["dst"]) == (
        "l2",
        "02:00:00:00:00:01",
        "02:00:00:00:00:02",
    )


def test_vlan_tagged_tcp(tmp_path: Path) -> None:
    fr = one_frame(
        tmp_path, eth(0x0800, ipv4("10.1.0.1", "10.1.0.2", 6, tcp(1234, 443)), vlan=10)
    )
    assert (fr["layer"], fr["src"], fr["sport"], fr["dst"], fr["dport"]) == (
        "l4",
        "10.1.0.1",
        "1234",
        "10.1.0.2",
        "443",
    )


def test_linux_sll(tmp_path: Path) -> None:
    fr = one_frame(
        tmp_path, sll(0x0800, ipv4("10.2.0.1", "10.2.0.2", 6, tcp(2222, 22))), link=113
    )
    assert (fr["layer"], fr["src"], fr["sport"], fr["dst"], fr["dport"]) == (
        "l4",
        "10.2.0.1",
        "2222",
        "10.2.0.2",
        "22",
    )


def test_raw_ip(tmp_path: Path) -> None:
    fr = one_frame(
        tmp_path, ipv4("10.3.0.1", "10.3.0.2", 17, udp(1000, 2000)), link=101
    )
    assert (fr["layer"], fr["src"], fr["sport"], fr["dst"], fr["dport"]) == (
        "l4",
        "10.3.0.1",
        "1000",
        "10.3.0.2",
        "2000",
    )


# ---- capture formats ---------------------------------------------------------------------------------------------


def test_classic_nanosecond_truncates_to_the_microsecond(tmp_path: Path) -> None:
    cap = pcap(tmp_path / "ns.pcap", [(SEC, 350666999, TCP_FRAME)], nsec=True)
    p, out, st = frames_of(
        tmp_path, cap, [mmt_line(292, [event(ts(SEC, 350666), 1, [])])]
    )
    assert p.returncode == 0, p.stderr
    assert out[0]["_frame"]["src"] == "10.0.0.1" and st["frames_events_ok"] == "1"


def test_big_endian_classic(tmp_path: Path) -> None:
    cap = pcap(
        tmp_path / "be.pcap", [(SEC, 1, b"\0" * 14), (SEC, 2, TCP_FRAME)], en=">"
    )
    p, out, _ = frames_of(tmp_path, cap, [mmt_line(292, [event(ts(SEC, 2), 2, [])])])
    assert p.returncode == 0, p.stderr
    assert out[0]["_frame"]["dport"] == "80" and out[0]["_frame"]["counter"] == 2


def test_pcapng_nanosecond_tsresol(tmp_path: Path) -> None:
    # .123456999 s must read as .123456, as libpcap truncates (floating point would round to .123457)
    units = SEC * 10**9 + 123456999
    cap = pcapng(
        tmp_path / "ns.pcapng",
        [(units - 10**9, b"\0" * 14), (units, TCP_FRAME)],
        tsresol=9,
    )
    p, out, st = frames_of(
        tmp_path, cap, [mmt_line(292, [event(ts(SEC, 123456), 2, [])])]
    )
    assert p.returncode == 0, p.stdout + p.stderr
    assert out[0]["_frame"]["src"] == "10.0.0.1" and st["frames_read"] == "2"


def test_pcapng_default_microseconds(tmp_path: Path) -> None:
    cap = pcapng(tmp_path / "us.pcapng", [(SEC * 10**6 + 350666, TCP_FRAME)])
    p, out, st = frames_of(
        tmp_path, cap, [mmt_line(292, [event(ts(SEC, 350666), 1, [])])]
    )
    assert p.returncode == 0, p.stderr
    assert out[0]["_frame"]["sport"] == "40000" and st["tuple_source"] == "pcap_frame"


# ---- guard and status --------------------------------------------------------------------------------------------


def test_timestamp_off_by_one_microsecond_fails(tmp_path: Path) -> None:
    cap = pcap(tmp_path / "t.pcap", [(SEC, 350666, TCP_FRAME)])
    p, out, st = frames_of(
        tmp_path, cap, [mmt_line(292, [event(ts(SEC, 350667), 1, [])])]
    )
    assert p.returncode == 1
    assert st["frames_events_ts_mismatch"] == "1" and st["frames_events_ok"] == "0"
    assert st["tuple_source"] == "guard_failed"
    assert "_frame" not in out[0]


def test_counter_past_last_frame_fails(tmp_path: Path) -> None:
    cap = pcap(tmp_path / "t.pcap", [(SEC, 350666, TCP_FRAME)])
    p, _, st = frames_of(
        tmp_path, cap, [mmt_line(292, [event(ts(SEC, 350666), 5, [])])]
    )
    assert p.returncode == 1
    assert (
        st["frames_events_frame_missing"] == "1"
        and st["tuple_source"] == "guard_failed"
    )


def test_status_line_keys_and_stdout_summary(tmp_path: Path) -> None:
    cap = pcap(
        tmp_path / "t.pcap",
        [
            (SEC, 1, TCP_FRAME),
            (SEC, 2, eth(0x0800, ipv4("10.0.0.1", "10.0.0.9", 1, icmp()))),
        ],
    )
    lines = [
        "# header line kept as is\n",
        mmt_line(292, [event(ts(SEC, 1), 1, [])]),
        mmt_line(291, [event(ts(SEC, 2), 2, [])]),
    ]
    p, _, st = frames_of(tmp_path, cap, lines)
    assert p.returncode == 0, p.stderr
    assert st == {
        "frames_alerts": "2",
        "frames_events_ok": "2",
        "frames_events_ts_mismatch": "0",
        "frames_events_frame_missing": "0",
        "frames_alerts_unresolved": "0",
        "frames_read": "2",
        "frames_layers": "l3:1,l4:1",
        "tuple_source": "pcap_frame",
    }
    assert p.stdout.startswith(
        "mmt_frames: alerts=2 events_ok=2 events_ts_mismatch=0 events_frame_missing=0 frames_read=2"
    )
    assert p.stdout.rstrip().endswith(" alerts_unresolved=0")
    assert (
        (tmp_path / "mmt.frames.csv")
        .read_text()
        .startswith("# header line kept as is\n")
    )


def test_no_status_flag_writes_no_status(tmp_path: Path) -> None:
    cap = pcap(tmp_path / "t.pcap", [(SEC, 1, TCP_FRAME)])
    p, out, st = frames_of(
        tmp_path, cap, [mmt_line(292, [event(ts(SEC, 1), 1, [])])], status=False
    )
    assert p.returncode == 0 and st is None and out[0]["_frame"]["src"] == "10.0.0.1"


def test_multi_event_alert_takes_latest_event_frame(tmp_path: Path) -> None:
    other = eth(0x0800, ipv4("10.9.9.9", "10.0.0.2", 6, tcp(5555, 8080)))
    cap = pcap(tmp_path / "t.pcap", [(SEC, 1, TCP_FRAME), (SEC, 2, other)])
    # event_1 is the later packet: the latest timestamp wins, not the key order
    p, out, _ = frames_of(
        tmp_path,
        cap,
        [mmt_line(292, [event(ts(SEC, 2), 2, []), event(ts(SEC, 1), 1, [])])],
    )
    assert p.returncode == 0, p.stderr
    fr = out[0]["_frame"]
    assert (fr["counter"], fr["src"], fr["sport"], fr["timestamp"]) == (
        2,
        "10.9.9.9",
        "5555",
        float(ts(SEC, 2)),
    )


def test_brace_in_description(tmp_path: Path) -> None:
    cap = pcap(tmp_path / "t.pcap", [(SEC, 1, TCP_FRAME)])
    p, _, st = frames_of(
        tmp_path, cap, [mmt_line(292, [event(ts(SEC, 1), 1, [])], desc="odd { brace")]
    )
    assert p.returncode == 0, p.stderr
    assert st["frames_events_ok"] == "1"
    assert '"odd { brace",{' in (tmp_path / "mmt.frames.csv").read_text()


def test_alert_whose_events_lack_counter_is_unresolved(tmp_path: Path) -> None:
    cap = pcap(tmp_path / "t.pcap", [(SEC, 1, TCP_FRAME)])
    no_counter = f'{{"timestamp":{ts(SEC, 1)},"attributes":[["ip.src","10.0.0.1"]]}}'
    lines = [mmt_line(292, [event(ts(SEC, 1), 1, [])]), mmt_line(291, [no_counter])]
    p, out, st = frames_of(tmp_path, cap, lines)
    assert p.returncode == 1
    assert st["frames_alerts_unresolved"] == "1" and st["frames_events_ok"] == "1"
    assert (
        st["frames_events_ts_mismatch"] == "0"
        and st["frames_events_frame_missing"] == "0"
    )
    assert st["tuple_source"] == "guard_failed"
    assert p.stdout.rstrip().endswith(" alerts_unresolved=1")
    assert "_frame" in out[0] and "_frame" not in out[1]


def test_non_event_keys_are_not_events(tmp_path: Path) -> None:
    cap = pcap(tmp_path / "t.pcap", [(SEC, 1, TCP_FRAME)])
    line = mmt_line(292, [event(ts(SEC, 1), 1, [])]).replace(
        "}}\n", '},"_note":{"counter":9},"extra":7}\n'
    )
    p, out, st = frames_of(tmp_path, cap, [line])
    assert p.returncode == 0, p.stderr
    assert st["frames_alerts_unresolved"] == "0" and st["frames_events_ok"] == "1"
    assert st["frames_events_frame_missing"] == "0" and out[0]["_frame"]["counter"] == 1


@pytest.mark.parametrize("sep", ["\x85", "\u2028", "\x0b"])
def test_unicode_line_separator_in_description_stays_one_line(
    tmp_path: Path, sep: str
) -> None:
    cap = pcap(tmp_path / "t.pcap", [(SEC, 1, TCP_FRAME)])
    p, _, st = frames_of(
        tmp_path, cap, [mmt_line(292, [event(ts(SEC, 1), 1, [])], desc=f"odd{sep}desc")]
    )
    assert p.returncode == 0, p.stderr
    assert st["frames_alerts"] == "1" and st["frames_events_ok"] == "1"
    assert f'"odd{sep}desc",{{' in (tmp_path / "mmt.frames.csv").read_text(
        encoding="utf-8"
    )


# ---- input guards ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("nargs", [2, 4])
def test_wrong_argument_count_exits_2(tmp_path: Path, nargs: int) -> None:
    st = tmp_path / "status"
    p = run(MMT_FRAMES, "--status", st, *[tmp_path / f"a{i}" for i in range(nargs)])
    assert p.returncode == 2 and "usage" in p.stderr and not st.exists()
    if nargs > 3:
        assert "mergecap" in p.stderr


def test_two_section_pcapng_exits_2(tmp_path: Path) -> None:
    cap = pcapng(tmp_path / "two.pcapng", [(SEC * 10**6 + 1, TCP_FRAME)], sections=2)
    p, _, st = frames_of(tmp_path, cap, [mmt_line(292, [event(ts(SEC, 1), 1, [])])])
    assert p.returncode == 2 and "more than one section" in p.stderr and st is None


def test_not_a_capture_exits_2(tmp_path: Path) -> None:
    bad = tmp_path / "x.pcap"
    bad.write_bytes(b"not a pcap at all, 24+ bytes long")
    p, _, st = frames_of(tmp_path, bad, [mmt_line(292, [event(ts(SEC, 1), 1, [])])])
    assert p.returncode == 2 and st is None


# ---- alerts.py mmt on mmt_frames.py output -----------------------------------------------------------------------


def test_alerts_mmt_end_to_end(tmp_path: Path) -> None:
    other = eth(0x0800, ipv4("10.9.9.9", "10.0.0.2", 6, tcp(5555, 8080)))
    cap = pcap(tmp_path / "t.pcap", [(SEC, 1, TCP_FRAME), (SEC, 2, other)])
    lines = [
        mmt_line(
            292,
            [
                event(ts(SEC, 1), 1, [["ip.src", "10.0.0.1"], ["tcp.dest_port", 80]]),
                event(ts(SEC, 2), 2, [["ip.dst", "10.0.0.2"]]),
            ],
        ),
        mmt_line(291, [event(ts(SEC, 1), 1, [["ip.src", "10.0.0.1"]])]),
    ]
    p, _, _ = frames_of(tmp_path, cap, lines)
    assert p.returncode == 0, p.stderr
    # a third alert without _frame (as if MMT_FRAMES=0 or no frame): falls back to the printed attributes
    framed = (tmp_path / "mmt.frames.csv").read_text()
    framed += mmt_line(
        293,
        [
            event(
                ts(SEC, 3),
                7,
                [
                    ["ip.src", "10.5.5.5"],
                    ["ip.dst", "10.6.6.6"],
                    ["udp.src_port", 9],
                    ["udp.dest_port", 53],
                ],
            )
        ],
    )
    (tmp_path / "mmt.final.csv").write_text(framed)
    out = tmp_path / "out"
    a = run(ALERTS, "mmt", tmp_path / "mmt.final.csv", out)
    assert a.returncode == 0, a.stderr
    assert "alerts=3" in a.stdout and "bad=0" in a.stdout
    with gzip.open(out / "alerts.tsv.gz", "rt") as f:
        rows = [r.rstrip("\n").split("\t") for r in f]
    assert rows == [
        [ts(SEC, 2), "292", "6", "10.9.9.9", "5555", "10.0.0.2", "8080"],
        [ts(SEC, 1), "291", "6", "10.0.0.1", "40000", "10.0.0.2", "80"],
        [ts(SEC, 3), "293", "17", "10.5.5.5", "9", "10.6.6.6", "53"],
    ]
    with gzip.open(out / "mmt_events.tsv.gz", "rt") as f:
        ev = [r.rstrip("\n").split("\t") for r in f]
    assert ev == [
        ["alert_row", "sid", "event", "counter", "timestamp", "tuple_frame"],
        ["1", "292", "event_1", "1", ts(SEC, 1), "0"],
        ["1", "292", "event_2", "2", ts(SEC, 2), "1"],
        ["2", "291", "event_1", "1", ts(SEC, 1), "1"],
        ["3", "293", "event_1", "7", ts(SEC, 3), "0"],
    ]


def test_alerts_other_engines_write_no_event_table(tmp_path: Path) -> None:
    raw = tmp_path / "eve.json"
    raw.write_text("")
    a = run(ALERTS, "suricata", raw, tmp_path / "out")
    assert a.returncode == 0, a.stderr
    assert (tmp_path / "out" / "alerts.tsv.gz").exists() and not (
        tmp_path / "out" / "mmt_events.tsv.gz"
    ).exists()
