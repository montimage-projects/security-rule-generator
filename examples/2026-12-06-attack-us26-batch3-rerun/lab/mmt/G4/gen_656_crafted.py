#!/usr/bin/env python3
"""Crafted negative/positive trace for rule 656 (US26 batch-3 rerun, writer mmt-G4). Label: crafted.
Flow 1 (benign): HTTP POST to TCP 8080 whose body spans two more segments of raw bytes (continuation
segments must not alert: only the first client payload of a connection is judged).
Flow 2 (benign): TLS ClientHello record header to TCP 8080.
Flow 3 (attack shape): a raw binary blob opening a connection to TCP 8080 (netcat-style, inert bytes).
Usage: gen_656_crafted.py OUT.pcap"""
import sys
from scapy.all import Ether, IP, TCP, Raw, wrpcap
C, S = "198.51.100.140", "198.51.100.130"
Ec = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
Es = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
pkts = []
def flow(sport, segs):
    seq, sseq = 1000, 5000
    pkts.extend([Ec/IP(src=C, dst=S)/TCP(sport=sport, dport=8080, flags="S", seq=seq),
                 Es/IP(src=S, dst=C)/TCP(sport=8080, dport=sport, flags="SA", seq=sseq, ack=seq+1),
                 Ec/IP(src=C, dst=S)/TCP(sport=sport, dport=8080, flags="A", seq=seq+1, ack=sseq+1)])
    seq += 1
    for s in segs:
        pkts.append(Ec/IP(src=C, dst=S)/TCP(sport=sport, dport=8080, flags="PA", seq=seq, ack=sseq+1)/Raw(s))
        seq += len(s)
        pkts.append(Es/IP(src=S, dst=C)/TCP(sport=8080, dport=sport, flags="A", seq=sseq+1, ack=seq))
body = bytes(range(256)) * 8
flow(41001, [b"POST /upload HTTP/1.1\r\nHost: app.invalid\r\nContent-Length: %d\r\n\r\n" % len(body), body[:1024], body[1024:]])
flow(41002, [bytes.fromhex("160301") + b"\x00\x40" + b"\x01" + bytes(63)])
flow(41003, [b"\x7fINERT-LAB-BLOB\x00" + bytes(range(200))])
wrpcap(sys.argv[1], pkts)
