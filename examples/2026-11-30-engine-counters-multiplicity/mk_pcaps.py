#!/usr/bin/env python3
"""Build the pcaps of the counters/multiplicity experiment (needs scapy):

  scan5.pcap       5 TCP SYN probes 10.10.0.1 -> 10.10.0.2, ports 2000-2004
  scan10.pcap      10 TCP SYN probes 10.10.0.1 -> 10.10.0.2, ports 2000-2009
  handshake5.pcap  5 benign TCP handshakes 10.10.0.1 -> 10.10.0.2 port 80
                   (SYN + SYN-ACK + ACK each)

Usage: python3 mk_pcaps.py [outdir]   (default ./pcaps next to this script)
"""
import os
import sys

from scapy.all import IP, TCP, wrpcap

T0 = 1764547200  # fixed epoch so the pcaps rebuild byte-identical
SRC, DST = "10.10.0.1", "10.10.0.2"


def scan_pcap(path, n):
    pkts = []
    for i in range(n):
        p = IP(src=SRC, dst=DST) / TCP(sport=40000 + i, dport=2000 + i, flags="S", seq=1000 + i)
        p.time = T0 + i * 0.1
        pkts.append(p)
    wrpcap(path, pkts)
    print(f"{path}: {n} SYN probes to ports 2000-{1999 + n}")


def handshake_pcap(path, n):
    pkts, t = [], T0
    for i in range(n):
        sport = 50000 + i
        seq_c, seq_s = 2000 + i, 9000 + i
        for pkt in (
            IP(src=SRC, dst=DST) / TCP(sport=sport, dport=80, flags="S", seq=seq_c),
            IP(src=DST, dst=SRC) / TCP(sport=80, dport=sport, flags="SA", seq=seq_s, ack=seq_c + 1),
            IP(src=SRC, dst=DST) / TCP(sport=sport, dport=80, flags="A", seq=seq_c + 1, ack=seq_s + 1),
        ):
            pkt.time = t
            pkts.append(pkt)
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
