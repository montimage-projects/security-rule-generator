"""The committed experiment pcaps must be Ethernet linktype.

mmt_sec_standalone only extracts ip./tcp. attributes from LINKTYPE_ETHERNET
frames; a raw-IPv4 pcap (network=228) is read but matches nothing — the
measured table in the example README cannot come out of such a pcap."""

from __future__ import annotations

import struct
from pathlib import Path

from helpers import REPO_ROOT

PCAP_DIR = REPO_ROOT / "examples" / "2026-11-30-engine-counters-multiplicity" / "pcaps"
MAGICS = {
    b"\xa1\xb2\xc3\xd4": ">",
    b"\xd4\xc3\xb2\xa1": "<",
    b"\xa1\xb2\x3c\x4d": ">",
    b"\x4d\x3c\xb2\xa1": "<",
}
LINKTYPE_ETHERNET = 1


def linktype(pcap: Path) -> int:
    header = pcap.read_bytes()[:24]
    assert len(header) == 24, f"{pcap.name} is shorter than a pcap global header"
    endian = MAGICS.get(header[:4])
    assert endian, f"{pcap.name} is not a libpcap file (bad magic {header[:4].hex()})"
    return struct.unpack(endian + "I", header[20:24])[0]


def test_the_experiment_pcaps_are_ethernet_linktype() -> None:
    pcaps = sorted(PCAP_DIR.glob("*.pcap"))
    assert pcaps, f"no committed pcaps in {PCAP_DIR}"
    for pcap in pcaps:
        assert linktype(pcap) == LINKTYPE_ETHERNET, (
            f"{pcap.name} has linktype {linktype(pcap)}, expected 1 (EN10MB): "
            "mk_pcaps.py must wrap packets in Ether()"
        )
