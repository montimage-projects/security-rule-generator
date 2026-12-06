"""Crafted TeamViewer wire markers (synthetic). Only the bytes the public sources document are meaningful:
 - ET Open 2008794/2008795: TCP 5938 keep-alive, 5-byte payload 17 24 1B 00 00, both directions
 - nDPI src/lib/protocols/teamviewer.c (dev, fetched 2026-12-05): TCP payload starts 17 24 (later 11 30); UDP payload > 13 bytes,
   byte 0 a counter starting at 0x00, bytes 11-12 = 17 24, port 5938
 - ET Open 2060630 and TeamViewer's network requirements: clients resolve <name>.teamviewer.com (master/router/ping servers)
Every other byte is a deterministic filler (0x5A..). Deterministic: no clock, no randomness.
Roles: client 10.0.0.1 (TeamViewer client), server 10.0.0.2 (TeamViewer router / DNS resolver).
"""
import os, struct, sys
sys.path.insert(0, "/cyberlab")
import craft_pcap as cp
from pathlib import Path

out = Path(os.environ["OUT"]); name = out.name
F = lambda n, b=0x5A: bytes([b]) * n

def dns_q(qid, qname, qtype=1):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in qname.split(".")) + b"\0"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", qtype, 1)
def dns_r(qid, qname, ip):
    q = dns_q(qid, qname)[12:]
    return struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0) + q + bytes.fromhex("c00c000100010000012c0004") + bytes(ip)

pk = []
if name == "attack-tcp.pcap":
    pl = [("c", bytes.fromhex("17240a20") + F(28)), ("s", bytes.fromhex("17240b20") + F(28)),
          ("c", bytes.fromhex("17241b0000")), ("s", bytes.fromhex("17241b0000")),
          ("c", bytes.fromhex("1130") + F(46)), ("s", bytes.fromhex("1130") + F(46)),
          ("c", bytes.fromhex("17241b0000")), ("s", bytes.fromhex("17241b0000"))]
    pk = cp.frames("tcp", {"sport": 49712, "dport": 5938}, pl)
elif name == "attack-udp.pcap":
    pl = []
    for i in range(6):
        pl.append(("c", bytes([i]) + F(10) + bytes.fromhex("1724") + F(27)))
        pl.append(("s", bytes([i]) + F(10) + bytes.fromhex("1724") + F(27)))
    pk = cp.frames("udp", {"sport": 49713, "dport": 5938}, pl)
elif name == "attack-dns.pcap":
    pl = []
    for i, n in enumerate(["master3.teamviewer.com", "router7.teamviewer.com", "ping3.teamviewer.com"]):
        pl += [("c", dns_q(0x2000 + i, n)), ("s", dns_r(0x2000 + i, n, [192, 0, 2, 50 + i]))]
    pk = cp.frames("udp", {"sport": 53001, "dport": 53}, pl)
elif name == "benign.pcap":
    # look-alikes: TLS on 443 (record type 0x17 = application data), web visit to www.teamviewer.com, a name that only
    # contains "teamviewer", RTP-like UDP traffic, and a TCP session to 5938 that is not TeamViewer framing
    pk += cp.frames("tcp", {"sport": 49800, "dport": 443}, [("c", bytes.fromhex("160301003a010000360303") + F(55)), ("s", bytes.fromhex("1603030031020000") + F(45)),
                                                         ("c", bytes.fromhex("1703030020") + F(32)), ("s", bytes.fromhex("1703030040") + F(64))])
    pl = []
    for i, n in enumerate(["www.teamviewer.com", "teamviewer.com.example.net", "www.example.com", "update.microsoft.com"]):
        pl += [("c", dns_q(0x3000 + i, n)), ("s", dns_r(0x3000 + i, n, [192, 0, 2, 80 + i]))]
    pk += cp.frames("udp", {"sport": 53002, "dport": 53}, pl)
    pk += cp.frames("udp", {"sport": 40000, "dport": 5004}, [("c", bytes.fromhex("80600001") + F(8) + bytes.fromhex("1724") + F(30)) for _ in range(4)])
    pk += cp.frames("tcp", {"sport": 49900, "dport": 5938}, [("c", b"GET / HTTP/1.1\r\nHost: app\r\n\r\n"), ("s", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")])
else:
    sys.exit("unknown trace " + name)
cp.write_pcap(out, pk, 1764892800.0)
