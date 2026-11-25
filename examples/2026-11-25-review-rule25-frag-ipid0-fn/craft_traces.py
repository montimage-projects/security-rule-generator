#!/usr/bin/env python3
"""Crafted (synthetic) traces for the rule-25 review. Written with scapy, no network.

crafted-reverse-id0.pcap     the stock 25.ip_frag_overlap_reverse pcap with the IP ID set to 0
                             (checksums recomputed); everything else byte-identical
crafted-benign-id0-df.pcap   an ID-0 datagram in two fragments, last fragment first, no overlap,
                             then an ordinary unfragmented DF packet with ID 0 between the same
                             hosts 1 ms later (what a Linux unconnected UDP socket sends)
crafted-labshape-id0.pcap    the lab generator's attack (3 UDP datagrams, ID 0, overlapping fragments
                             sent last fragment first, 0.5 ms apart, datagrams 200 ms apart), written
                             offline because the lab's Docker bridge drops overlapping datagrams
crafted-lower-mf0.pcap       2 datagrams (ID 0, then ID 13107) whose second fragment has a lower
                             offset and MF=0 (a conflicting end of datagram): offset 32 MF=1 16 bytes,
                             then offset 16 MF=0 24 bytes, bytes 32-39 sent twice
crafted-idreuse-unfrag.pcap  a last fragment (offset 16, MF=0) then, 0.5 ms later, an unfragmented
                             packet (MF=0, offset 0, no DF) reusing its ID: once with ID 8738, once
                             with ID 0. No receiver reassembles the two: no overlap exists
Usage: craft_traces.py <stock-reverse.pcap> <out-dir>
"""
import sys
from scapy.all import rdpcap, wrpcap, Ether, IP, UDP, Raw

stock, out = sys.argv[1], sys.argv[2]

pkts = rdpcap(stock)
new = []
for p in pkts:
    q = p.copy()
    q[IP].id = 0
    del q[IP].chksum
    q = q.__class__(bytes(q))
    q.time = p.time
    new.append(q)
wrpcap(f"{out}/crafted-reverse-id0.pcap", new)

src, dst = "198.51.100.25", "198.51.100.10"
eth = Ether(src="02:00:00:00:19:01", dst="02:00:00:00:19:02")
t0 = 1795000000.0
payload = bytes(range(72))          # UDP header (8) + 64 bytes: 72 bytes of IP payload
udp = bytes(UDP(sport=40000, dport=9999, len=8 + 64) / Raw(payload[:64]))
# fragments: [0,64) MF=1 and [64,72) MF=0 -> no overlap
last = eth / IP(src=src, dst=dst, id=0, flags=0, frag=64 // 8, proto=17) / Raw(udp[64:])
first = eth / IP(src=src, dst=dst, id=0, flags="MF", frag=0, proto=17) / Raw(udp[:64])
df = eth / IP(src=src, dst=dst, id=0, flags="DF", proto=17) / UDP(sport=40001, dport=9999) / Raw(b"x" * 200)
seq = []
for i in range(3):
    base = t0 + i * 0.5
    for dt, p in ((0.0, last), (0.0005, first), (0.0015, df)):
        q = p.__class__(bytes(p))
        q.time = base + dt
        seq.append(q)
wrpcap(f"{out}/crafted-benign-id0-df.pcap", seq)
def frames(spec, t0):
    out = []
    for dt, p in spec:
        q = p.__class__(bytes(p)); q.time = t0 + dt; out.append(q)
    return out

a, v = "198.51.100.66", "198.51.100.10"
le = Ether(src="02:00:00:00:19:66", dst="02:00:00:00:19:10")
seq = []
for i in range(3):
    udp = bytes(UDP(sport=40000 + i, dport=9999, len=48, chksum=0) / Raw(b"A" * 40))
    last = le / IP(src=a, dst=v, id=0, flags=0, frag=2, proto=17) / Raw(udp[16:48])
    first = le / IP(src=a, dst=v, id=0, flags="MF", frag=0, proto=17) / Raw(udp[:16] + b"B" * 8)
    seq += frames(((0.0, last), (0.0005, first)), t0 + i * 0.2)
wrpcap(f"{out}/crafted-labshape-id0.pcap", seq)

seq = []
for i, ipid in enumerate((0, 13107)):
    hi = le / IP(src=a, dst=v, id=ipid, flags="MF", frag=4, proto=17) / Raw(b"C" * 16)   # [32,48)
    lo = le / IP(src=a, dst=v, id=ipid, flags=0, frag=2, proto=17) / Raw(b"D" * 24)      # [16,40), MF=0
    seq += frames(((0.0, hi), (0.0005, lo)), t0 + i * 0.2)
wrpcap(f"{out}/crafted-lower-mf0.pcap", seq)

seq = []
for i, ipid in enumerate((8738, 0)):
    frag = le / IP(src=a, dst=v, id=ipid, flags=0, frag=2, proto=17) / Raw(b"E" * 32)
    whole = le / IP(src=a, dst=v, id=ipid, flags=0, proto=17) / UDP(sport=42000 + i, dport=9999) / Raw(b"F" * 16)
    seq += frames(((0.0, frag), (0.0005, whole)), t0 + i * 0.2)
wrpcap(f"{out}/crafted-idreuse-unfrag.pcap", seq)
print("wrote", len(new), "and", len(seq), "packets")
