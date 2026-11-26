# Traces

No capture is stored in this bundle. Each entry describes one trace label used in `recall-guard.txt` and `candidates.txt`; `session-shape.txt` gives the measured shape of every one.
Rungs of the evidence ladder: 1 = supplied with the request (none), 2 = stock check captures of the test bed, 3 = lab and field captures, 4 = edited or crafted.

Asked for but not available: the TII-SSRC-23 dataset's own capture (the rule's original evidence) is not on the review host, and no crafted `-sF`/`-sM` capture from the deployment's earlier work was found. The FIN and Maimon scans below are new lab captures.

## Field captures (rung 3)

Two captures of the affected workstation's own traffic on its monitored interface, taken during the review with tcpdump in a container (no change to the host or the probe). Both start while long-lived streams are already open, so they hold streams whose handshake is missing. They stay on the review host.

| Label | Kind for rule 313 | Content |
|---|---|---|
| `own-host-tls-15min` | benign | 15 minutes of TCP port 443 and of the coding-agent CLI's server: 104,193 frames, 409 TCP streams (35 started before the capture), 709 FIN/ACK, no bare FIN, 358 FIN/ACK from a port below 1024 to a port at or above 32768 (servers closing the workstation's connections). The most distinct FIN-family destination ports in one 10 s bucket: 10, below the original's 12. |
| `own-host-alltcp-12min` | benign | 12 minutes of all TCP, headers only (256-byte snap length): 23,871 frames, 425 streams (21 started before the capture), 762 FIN/ACK, no bare FIN, 378 from a service port to an ephemeral port. Most distinct FIN-family destination ports in one 10 s bucket: 8. |

Neither capture reached the original rule's threshold, so neither reproduces the field alert by itself (the alerts come about once per probe run, see `research.md`). They show the traffic the rule watches on that host: every FIN-family packet is an ordinary close, and about half are a server closing the workstation's connection.

## Lab captures (rung 3)

All made with cyberlab 1.4.0 on an isolated Docker network: a generator container and a victim running nginx 1.27.5 with TLS on port 443 and plain HTTP on port 80 (`keepalive_timeout 3s`), every other port closed. Captured on the victim side. Scans use nmap 7.95 with `-n -Pn --max-retries 0`, on the 100 most common ports unless stated.

| Label | Kind for rule 313 | Content |
|---|---|---|
| `nmap-fin-scan` | attack | `nmap -sF -T4`: 100 bare FIN probes from one source port to 100 ports in a few milliseconds, 98 answered by RST/ACK (80 and 443 are open and stay silent). 198 frames. |
| `nmap-maimon-scan` | attack | `nmap -sM -T4`: 100 FIN/ACK probes to 100 ports, each answered by a RST. 200 frames. |
| `nmap-fin-scan-t2` | attack | `nmap -sF -T2`: the same 100 probes paced 0.4 s apart over 40 s, 25 distinct ports per 10 s. 198 frames. |
| `nmap-maimon-sport443` | attack | `nmap -sM -T4 -g 443`: 100 FIN/ACK probes sent from source port 443; 7 of the 100 target ports are at or above 32768. 200 frames. |
| `maimon-sport443-highports` | evasion | `nmap -sM -T4 -g 443 -p 32768-32867`: 100 FIN/ACK probes from source port 443 to 100 ports at or above 32768, each answered by a RST. Shaped like a server closing client connections. 200 frames. |
| `https-server-close` | benign | A Python TLS client opens 24 keep-alive HTTPS connections to the server within about 0.1 s, sends one request on each and waits. After 3 s nginx closes all 24 (TLS close_notify, then FIN/ACK to each client port); the client answers each with its own FIN/ACK. Every handshake is in the capture; the client opens every connection. 456 frames. |
| `https-client-close` | benign | The same 24 connections, closed by the client right after the responses: 24 client FIN/ACKs to port 443 and 24 server FIN/ACKs to 24 client ports, within 0.6 s. 384 frames. |
| `nmap-syn-scan` | must stay silent | `nmap -sS`, 100 SYN probes. Another rule's traffic. 202 frames. |
| `nmap-ack-scan` | must stay silent | `nmap -sA`, 100 ACK probes. 200 frames. |
| `nmap-null-scan` | must stay silent | `nmap -sN`, 100 probes with no flag. 198 frames. |
| `nmap-xmas-scan` | must stay silent | `nmap -sX`, 100 FIN+PSH+URG probes (FIN set, but not the flag values 1 or 17 the rule tests). 198 frames. |

Every lab trace passed its cyberlab expectations (counts, distinct ports, 10 s windows, pacing, both directions). To regenerate an equivalent: a cyberlab mission with one nginx TLS target and one generator image holding nmap and a small Python `ssl` client; run the scan types and the two keep-alive client modes above; capture in the target's network namespace.

## EDITED (rung 4)

Made with tshark 4.2.5 `-Y` filters, editcap time shifts and mergecap from the lab captures above.

| Label | Kind | Content |
|---|---|---|
| `https-server-close-nohs` | benign | `https-server-close` with every SYN and SYN/ACK frame removed: the probe never saw the handshakes. 408 frames. |
| `https-midstream-close` | benign | `https-server-close` from the first FIN on: what a probe restarted while the 24 streams sat idle sees. The servers' close_notify records and FIN/ACKs, the clients' answers. 143 frames. |
| `https-midstream-client-close` | benign | `https-client-close` from the first FIN on: each stream's first frame is a FIN/ACK. 72 frames. |
| `fin-scan-after-first-hour` | attack | `nmap-syn-scan`, then `nmap-fin-scan` shifted to start 3700 s after the trace's first frame. 400 frames over 3700 s. |
| `fin-then-maimon` | attack | `nmap-fin-scan`, then `nmap-maimon-scan` 60 s later, same scanner and target. 398 frames. |
| `fin-scan-after-benign-close` | attack | `https-client-close`, then `nmap-fin-scan` 60 s later. The original rule's one alert names a server close; the fixed rule's names the scanner. 582 frames. |

## CRAFTED (rung 4)

Synthetic frames written with scapy, client or scanner 10.0.0.2, server or target 10.0.0.1.

| Label | Kind | Content |
|---|---|---|
| `maimon-primed` | evasion | Maimon scan of 100 ports (fixed random sample of 1–9999) from source port 40000: before each FIN/ACK probe the scanner sends one ACK on the same port pair; the target answers both with a RST. 400 frames. |
| `https-midstream-fin-first` | benign | 24 client-opened streams to server port 443 seen only from their close: the server's FIN/ACK to the client port is each stream's first frame, then the client's ACK and FIN/ACK and the server's last ACK. Client ports 40000–40851, 0.3 ms apart. 96 frames. |
| `highport-midstream-fin-first` | benign | The same with the server on port 8443. 96 frames. |
| `highport-idle-close` | benign | 24 client-opened streams to server port 8443 with handshake, one request and one response each, then 1800 s idle, then closed by the server. 216 frames over 1800 s. |

Recipe of the crafted traces (`python3 craft313.py <outdir>`; one capture per label, written without a file extension):

```python
import random, sys
from scapy.all import Ether, IP, TCP, Raw, wrpcap

out = sys.argv[1]
A, V = "10.0.0.2", "10.0.0.1"          # scanner or client / target or server
MA, MV = "02:00:00:00:00:02", "02:00:00:00:00:01"
T0 = 1700000000.0
PORTS = random.Random(313).sample(range(1, 10000), 100)

def pkt(src, dst, sport, dport, flags, t, seq=1, ack=1, win=64240, data=b""):
    e = Ether(src=MA if src == A else MV, dst=MV if src == A else MA)
    p = e / IP(src=src, dst=dst, ttl=64) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, window=win)
    if data:
        p = p / Raw(data)
    p.time = t
    return p

def midstream_close(name, sport, n=24):
    pk = []
    for i in range(n):
        t = T0 + i * 300e-6
        cp = 40000 + 37 * i
        ss, cs = 5000 + i, 9000 + i
        pk.append(pkt(V, A, sport, cp, "FA", t, ss, cs))
        pk.append(pkt(A, V, cp, sport, "A", t + 40e-6, cs, ss + 1))
        pk.append(pkt(A, V, cp, sport, "FA", t + 60e-6, cs, ss + 1))
        pk.append(pkt(V, A, sport, cp, "A", t + 100e-6, ss + 1, cs + 1))
    pk.sort(key=lambda p: p.time)
    wrpcap(f"{out}/{name}", pk)

def idle_close(name, sport, idle, n=24):
    pk = []
    for i in range(n):
        t = T0 + i * 300e-6
        cp = 40000 + 37 * i
        cs, ss = 9000 + i, 5000 + i
        pk.append(pkt(A, V, cp, sport, "S", t, cs, 0))
        pk.append(pkt(V, A, sport, cp, "SA", t + 50e-6, ss, cs + 1))
        pk.append(pkt(A, V, cp, sport, "A", t + 100e-6, cs + 1, ss + 1))
        pk.append(pkt(A, V, cp, sport, "PA", t + 150e-6, cs + 1, ss + 1, data=bytes(200)))
        pk.append(pkt(V, A, sport, cp, "PA", t + 300e-6, ss + 1, cs + 201, data=bytes(300)))
        pk.append(pkt(A, V, cp, sport, "A", t + 350e-6, cs + 201, ss + 301))
        tc = t + idle
        pk.append(pkt(V, A, sport, cp, "FA", tc, ss + 301, cs + 201))
        pk.append(pkt(A, V, cp, sport, "FA", tc + 60e-6, cs + 201, ss + 302))
        pk.append(pkt(V, A, sport, cp, "A", tc + 100e-6, ss + 302, cs + 202))
    pk.sort(key=lambda p: p.time)
    wrpcap(f"{out}/{name}", pk)

def maimon_primed(name):
    rnd, pk, t = random.Random(1), [], T0
    for port in PORTS:
        seq, ack = rnd.getrandbits(32), rnd.getrandbits(32)
        pk.append(pkt(A, V, 40000, port, "A", t, seq, ack, 1024))
        pk.append(pkt(V, A, port, 40000, "R", t + 10e-6, ack, 0, 0))
        pk.append(pkt(A, V, 40000, port, "FA", t + 25e-6, seq, ack, 1024))
        pk.append(pkt(V, A, port, 40000, "R", t + 35e-6, ack, 0, 0))
        t += 50e-6
    wrpcap(f"{out}/{name}", pk)

idle_close("highport-idle-close", 8443, 1800)
midstream_close("https-midstream-fin-first", 443)
midstream_close("highport-midstream-fin-first", 8443)
maimon_primed("maimon-primed")
```

## Stock checks (rung 2)

| Label | Kind | Content |
|---|---|---|
| `stock-45-maimon` | attack | The capture of the test bed's check 45 (`nmap -sM`): 200 FIN/ACK probes from one scanner to 200 ports of one target. 400 frames. |
| `stock-44.45.56-http-parallel` | benign | The capture of check 44.45.56 (parallel HTTP clients): 16 client-opened connections closed by the server, FIN/ACK to 16 client ports. 288 frames. |
| `stock-28-xmas`, `stock-42-null`, `stock-44-ack` | must stay silent | The captures of checks 28 (XMAS scan), 42 (NULL scan) and 44 (`nmap -sA`). |

The whole stock set (97 checks) is also replayed by the regression diff; the original rule 313 alerts on 14 of them (`regression-diff.txt`).
