# Traces

No capture is stored in this bundle. Each entry describes one trace label used in `recall-guard.txt` and `candidates.txt`.
Rungs of the evidence ladder: 1 = supplied with the request (none here), 2 = stock check captures of the test bed, 3 = lab captures, 4 = crafted or edited in the container.

## Lab captures (rung 3)

All made with cyberlab 1.2.0 on an isolated network: a scanner or client container, and a target running nginx 1.27 that listens only on TCP port 80, no firewall. Captured on the target side. Scans use nmap 7.95 with `-n -Pn -T4 --max-retries 0` on the 100 most common ports.

| Label | Kind for rule 44 | Content |
|---|---|---|
| `nmap-ack-scan` | attack | `nmap -sA`: 100 bare ACKs from one source port to 100 ports in a few milliseconds, each answered by a RST. 201 frames. |
| `keepalive-http` | benign | A browser-like client opens 8 parallel keep-alive HTTP connections, sends 5 requests on each, closes them, and does it again: 16 connections, 80 requests, 448 frames. Every handshake is in the capture. The client opens every connection. |
| `syn-scan` | must stay silent | `nmap -sS`, 100 SYN probes. Another rule's traffic. |
| `fin-scan` | must stay silent | `nmap -sF`, 100 FIN probes. |
| `maimon-scan` | must stay silent | `nmap -sM`, 100 FIN/ACK probes, each answered by a RST. |
| `null-scan` | must stay silent | `nmap -sN`, 100 probes without flags. |
| `xmas-scan` | must stay silent | `nmap -sX`, 100 FIN+PSH+URG probes. |

To regenerate an equivalent: a cyberlab mission with one nginx target and one generator image holding nmap and a small Python HTTP client; run the scan types above and the keep-alive client; capture in the target's network namespace.

## EDITED (rung 4)

| Label | Kind | Content |
|---|---|---|
| `keepalive-no-handshake` | benign | `keepalive-http` with every SYN and SYN/ACK frame removed: the field condition "the probe never saw the handshake". 416 frames (32 removed). |

Recipe (tshark 4.2.2): `tshark -r <keepalive-http capture> -Y '!(tcp.flags.syn==1)' -w <output>`

## CRAFTED (rung 4)

Synthetic frames written with scapy 2.5.0. Scanner or client 10.0.0.2, target or server 10.0.0.1. Every scan sends 100 ACK probes to 100 different ports (fixed random sample of ports 1–9999), one probe every 50 µs.

| Label | Kind | Content |
|---|---|---|
| `ack-scan-sport443` | attack | ACK scan from source port 443; every probe answered by a RST. 200 frames. |
| `ack-scan-silent` | attack | ACK scan from source port 40000 against a target that never answers (filtered). 100 frames. |
| `ack-scan-sport443-silent` | attack | Both: source port 443, no answer. 100 frames. |
| `ack-scan-payload` | attack | ACK probes that carry 16 bytes of payload (what `nmap --data-length 16` does); RST answers. 200 frames. |
| `ack-scan-primed` | attack | Before each probe the scanner sends one PSH/ACK segment with 1 byte on the same port pair; the target answers both with a RST. 400 frames. |
| `ack-scan-primed-silent` | attack | Same priming, target never answers. 200 frames. |
| `https-midstream` | benign | 8 client-opened streams to server port 443, seen mid-stream, no handshake. 40 rounds 5 ms apart: on each stream the client sends a 1200-byte segment and the server answers with a pure ACK; every 5th round the server also sends 300 bytes and the client ACKs. 768 frames. |
| `https-midstream-oneway` | benign | `https-midstream` reduced to the frames sent by the server: what a probe sees when only one direction is mirrored. The server's first payload comes in round 5. 384 frames. |

Recipe (`python3 craft.py <outdir>`; one capture per label, written without a file extension):

```python
import random, sys
from scapy.all import Ether, IP, TCP, Raw, wrpcap

out = sys.argv[1]
A, V = "10.0.0.2", "10.0.0.1"           # scanner / client, target / server
MA, MV = "02:00:00:00:00:02", "02:00:00:00:00:01"
T0 = 1700000000.0
PORTS = random.Random(44).sample(range(1, 10000), 100)

def pkt(src, dst, sport, dport, flags, t, seq=1, ack=1, win=1024, data=b""):
    e = Ether(src=MA if src == A else MV, dst=MV if src == A else MA)
    p = e / IP(src=src, dst=dst, ttl=64) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, window=win)
    if data:
        p = p / Raw(data)
    p.time = t
    return p

def scan(name, sport, rst=True, data=b"", prime=False):
    rnd, pk, t = random.Random(1), [], T0
    for port in PORTS:
        seq, ack = rnd.getrandbits(32), rnd.getrandbits(32)
        if prime:   # one PSH/ACK data byte on the same port pair before the probe
            pk.append(pkt(A, V, sport, port, "PA", t, seq, ack, data=b"\x00"))
            if rst:
                pk.append(pkt(V, A, port, sport, "R", t + 10e-6, ack, 0, 0))
            t += 25e-6
            seq += 1
        pk.append(pkt(A, V, sport, port, "A", t, seq, ack, data=data))
        if rst:
            pk.append(pkt(V, A, port, sport, "R", t + 10e-6, ack, 0, 0))
        t += 50e-6
    wrpcap(f"{out}/{name}", pk)

def https(name, oneway=False):
    pk, n = [], 8
    cseq, sseq = [1000 + i for i in range(n)], [5000 + i for i in range(n)]
    for r in range(40):
        for i in range(n):
            t = T0 + r * 5e-3 + i * 200e-6
            cp = 50000 + 7 * i
            body = bytes(1200)
            pk.append(pkt(A, V, cp, 443, "PA", t, cseq[i], sseq[i], 64240, body))
            cseq[i] += len(body)
            pk.append(pkt(V, A, 443, cp, "A", t + 100e-6, sseq[i], cseq[i], 65160))
            if r % 5 == 4:
                rep = bytes(300)
                pk.append(pkt(V, A, 443, cp, "PA", t + 120e-6, sseq[i], cseq[i], 65160, rep))
                sseq[i] += len(rep)
                pk.append(pkt(A, V, cp, 443, "A", t + 150e-6, cseq[i], sseq[i], 64240))
    pk.sort(key=lambda p: p.time)
    if oneway:
        pk = [p for p in pk if p[IP].src == V]
    wrpcap(f"{out}/{name}", pk)

scan("ack-scan-sport443", 443)
scan("ack-scan-silent", 40000, rst=False)
scan("ack-scan-sport443-silent", 443, rst=False)
scan("ack-scan-payload", 40000, data=bytes(16))
scan("ack-scan-primed", 40000, prime=True)
scan("ack-scan-primed-silent", 40000, rst=False, prime=True)
https("https-midstream")
https("https-midstream-oneway", oneway=True)
```

## Stock check (rung 2)

| Label | Kind | Content |
|---|---|---|
| `29.http_0.9` | benign for rule 44 | The capture of upstream check 29 (HTTP 0.9 requests): one client opens 8 HTTP connections to one web server, in two bursts of 4, each with its full handshake. 74 frames. It is the only stock check on which rule 44 alerts. |

No stock check carries rule 44 as an attack: the test bed has no ACK-scan capture.
