#!/usr/bin/env python3
"""Build the pcaps of the counters/multiplicity experiment (needs scapy):

  scan5.pcap       5 TCP SYN probes 10.10.0.1 -> 10.10.0.2, ports 2000-2004
  scan10.pcap      10 TCP SYN probes 10.10.0.1 -> 10.10.0.2, ports 2000-2009
  handshake5.pcap  5 benign TCP handshakes 10.10.0.1 -> 10.10.0.2 port 80
                   (SYN + SYN-ACK + ACK each)

Every packet carries an Ethernet header so wrpcap writes LINKTYPE_ETHERNET
(network=1): mmt_sec_standalone only extracts ip./tcp. attributes from an
Ethernet linktype — raw-IPv4 pcaps (LINKTYPE_IPV4, 228) parse but match
nothing. MACs are locally administered (02:...), IPs are documentation range.

Usage: python3 mk_pcaps.py [outdir]   (default ./pcaps next to this script)
"""
import os
import sys

from scapy.all import Ether, IP, TCP, wrpcap

T0 = 1764547200  # fixed epoch so the pcaps rebuild byte-identical
SRC, DST = "10.10.0.1", "10.10.0.2"
SRC_MAC, DST_MAC = "02:00:00:0a:00:01", "02:00:00:0a:00:02"  # locally administered


def pkt(src, dst, **tcp_kw):
    if src == SRC:
        return Ether(src=SRC_MAC, dst=DST_MAC) / IP(src=src, dst=dst) / TCP(**tcp_kw)
    return Ether(src=DST_MAC, dst=SRC_MAC) / IP(src=src, dst=dst) / TCP(**tcp_kw)


def scan_pcap(path, n):
    pkts = []
    for i in range(n):
        p = pkt(SRC, DST, sport=40000 + i, dport=2000 + i, flags="S", seq=1000 + i)
        p.time = T0 + i * 0.1
        pkts.append(p)
    wrpcap(path, pkts)
    print(f"{path}: {n} SYN probes to ports 2000-{1999 + n}")


def handshake_pcap(path, n):
    pkts, t = [], T0
    for i in range(n):
        sport = 50000 + i
        seq_c, seq_s = 2000 + i, 9000 + i
        for p in (
            pkt(SRC, DST, sport=sport, dport=80, flags="S", seq=seq_c),
            pkt(DST, SRC, sport=80, dport=sport, flags="SA", seq=seq_s, ack=seq_c + 1),
            pkt(SRC, DST, sport=sport, dport=80, flags="A", seq=seq_c + 1, ack=seq_s + 1),
        ):
            p.time = t
            pkts.append(p)
            t += 0.05
        t += 0.35
    wrpcap(path, pkts)
    print(f"{path}: {n} handshakes to port 80 ({len(pkts)} packets)")


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "pcaps")
    os.makedirs(out, exist_ok=True)
    scan_pcap(os.path.join(out, "scan5.pcap"), 5)
    scan_pcap(os.path.join(out, "scan10.pcap"), 10)
    handshake_pcap(os.path.join(out, "handshake5.pcap"), 5)


if __name__ == "__main__":
    main()
