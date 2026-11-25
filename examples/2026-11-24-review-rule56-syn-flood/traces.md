# Traces

No capture is stored in this bundle. Each entry describes one trace label used in `recall-guard.txt`, `candidates.txt`, `tuning.txt` and `handshake-census.txt`.
Rungs of the evidence ladder: 1 = supplied with the request (none here), 2 = stock check captures of the test bed, 3 = lab captures, 4 = crafted in the container.
Frame and connection counts are copied from `handshake-census.txt`.

## Stock checks (rung 2)

The 36 check captures of mmt-security v1.2.20. None is a SYN flood. Rule 56 alerts on six of them (`regression-diff.txt`); all six are classed benign for this rule in `regression-classes.txt`.

| Check | Content, for rule 56 | Connections (completed) |
|---|---|---|
| `10.http.port` | one client, one server | 4 (4) |
| `15.nikto` | one Nikto scan of one web server: many short HTTP connections | 195 (195) |
| `29.http_0.9` | one client, HTTP connections to one server | 8 (8) |
| `30.31.nfs_upload` | one client, one server | 5 (5) |
| `37.WannaCry` | six clients; 24 connections to one address and port within 0.18 s | 25 (23; 2 SYNs without answer) |
| `77.log4shel_ldap_uri_params_ev0_1request` | two clients, three destinations | 4 (4) |

Two more checks hold uncompleted handshakes and stay silent with both rules: `3.SYNwithoutACK` (1 SYN) and `16.two_successive_SYN` (2 SYNs, both refused).

## Lab captures (rung 3)

All made with cyberlab 1.2.0 on isolated networks, one generator container and one target container, captured on the target side.

| Label | Kind for rule 56 | Content |
|---|---|---|
| `synflood` | attack | A standard-library raw-socket script sends 600 SYNs from random source ports to port 80 of nginx 1.27, about 1 ms apart, from its own address (not spoofed). The server answers each with a SYN/ACK; the sender's kernel, which never opened the connections, answers each SYN/ACK with a RST. 1800 frames in 0.69 s, 596 distinct connections, none completed. |
| `parallel-keepalive-http` | benign | A browser-like Python client opens 8 parallel keep-alive HTTP connections to nginx, 5 requests each, closes them, and repeats once. 16 connections, all completed, 448 frames. |
| `browsing-6-parallel` | benign | Page and assets fetched over 6 parallel keep-alive connections, a form POST, a download. 14 connections, all completed, 209 frames. |
| `six-http-gets` | benign | 6 HTTP GETs on 6 connections, 4 pings, 4 UDP datagrams. 82 frames. |
| `nikto-http-scan` | must stay silent | The Nikto web scanner against one server: 25 connections, all completed, 4082 frames. Another rule's traffic. |
| `hydra-ssh` | must stay silent | Hydra password guessing: 5 connections to port 22 within 0.4 s, all completed, 133 frames. Another rule's traffic. |
| `h2-request-flood` | must stay silent | 2000 HTTP/2 requests over 4 connections, all completed, 7044 frames. An application-layer flood: another rule's traffic. |
| `nmap-syn-scan` | must stay silent | `nmap -sS` (7.95) on the 100 most common ports: one SYN per port, 99 refused, 201 frames. Another rule's traffic. |

To regenerate equivalents: a cyberlab mission with one nginx target and one generator image holding Python, nmap, Nikto and Hydra. Run a raw-socket SYN sender (600 SYNs, 1 ms sleep, own address) for the flood, a threaded keep-alive HTTP client for the benign traces, and the three tools for the others. Capture in the target's network namespace.

## CRAFTED (rung 4)

Synthetic frames written with scapy 2.5.0, fixed random seed. Server 192.0.2.10; single client 198.51.100.7; "spoofed" sources are random 10.x.x.x addresses, one per SYN. Unless noted the SYN/ACK follows the SYN after 0.1 ms.

| Label | Kind | Content |
|---|---|---|
| `browser-burst` | benign | One client opens 30 connections to port 443 within 30 ms. The client's ACK comes 20 ms after the SYN/ACK. One request each, closed. 270 frames. |
| `busy-client` | benign | One client (a gateway or tunnel end point) opens 60 connections to 60 different servers in 0.6 s, all completed. 540 frames. |
| `tunnel-180ms` | benign | One address opens 200 connections to one server, 40 per second for 5 s. Each client ACK comes 180 ms after the SYN/ACK (long path). All completed. 1800 frames. |
| `dead-server` | benign | 6 connection attempts to a server that never answers; each SYN is retransmitted after 1, 3 and 7 s. 24 frames. |
| `refused-port` | benign | 80 attempts in 2 s to a closed port, each refused with RST/ACK. 160 frames. |
| `slow-path-busy` | benign | A busy server behind a very long path: 900 clients, 300 new connections per second for 3 s, each client ACK 700 ms after the SYN/ACK. All completed. 5400 frames. |
| `flood-200-per-s` | attack | Like `synflood` but 5 ms between SYNs: 400 SYNs in 2 s, SYN/ACK and client RST for each. 1200 frames. |
| `flood-20-per-s` | attack, boundary | 200 SYNs, 50 ms apart (10 s), SYN/ACK and client RST for each. The slowest of these floods that the original rule still sees. 600 frames. |
| `flood-10-per-s` | attack | 200 SYNs, 100 ms apart (20 s), same shape. 600 frames. |
| `flood-5-per-s` | attack | 100 SYNs, 200 ms apart (20 s), same shape. 300 frames. |
| `flood-spoofed` | attack | 600 SYNs, 1 ms apart, each from another source address; the server answers each; nothing follows. 1200 frames. |
| `flood-silent-server` | attack | The same flood with no answer from the server (backlog full, or the replies are not captured). 600 frames. |
| `flood-blind-ack` | attack | Spoofed flood where each SYN is followed by an ACK with a wrong acknowledgment number; the server answers that ACK with a RST and keeps the half-open entry. 2400 frames. |
| `flood-blind-ack-oneway` | attack | The same without any packet from the server (one-way capture). 1200 frames. |
| `connection-flood` | attack, not a SYN flood | One client opens 600 connections, 1 ms apart, completes every handshake and leaves them idle. 1800 frames. |

Recipe (run in the container; writes one capture per label into the output directory):

```python
import random, sys
from scapy.all import Ether, IP, TCP, Raw, wrpcap

OUT = sys.argv[1]
T0 = 1795000000.0
SRV, CLI = "192.0.2.10", "198.51.100.7"
MS, MC = "02:00:00:00:00:01", "02:00:00:00:00:02"

def pkt(t, src, dst, sport, dport, flags, seq=0, ack=0, payload=b""):
    to_server = dst == SRV or dst.startswith("203.0.113.")
    e = Ether(src=MC if to_server else MS, dst=MS if to_server else MC)
    p = e / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, window=64240)
    if payload:
        p = p / Raw(payload)
    p.time = t
    return p

def rnd_ip(r):
    return "10.%d.%d.%d" % (r.randint(0, 255), r.randint(0, 255), r.randint(1, 254))

def save(name, pkts):
    pkts.sort(key=lambda p: p.time)
    wrpcap("%s/%s" % (OUT, name), pkts)

def full_conn(r, t, src, dst, sport, dport, rtt_c=0.0002, rtt_s=0.0001, data=True, close=True):
    # SYN at t, SYN/ACK rtt_s later, client ACK rtt_c after that, optional request/response and FIN
    ci, si = r.getrandbits(32), r.getrandbits(32)
    out = [pkt(t, src, dst, sport, dport, "S", ci),
           pkt(t + rtt_s, dst, src, dport, sport, "SA", si, ci + 1),
           pkt(t + rtt_s + rtt_c, src, dst, sport, dport, "A", ci + 1, si + 1)]
    u = t + rtt_s + rtt_c + 0.001
    if data:
        req, rsp = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n", b"HTTP/1.1 204 No Content\r\n\r\n"
        out += [pkt(u, src, dst, sport, dport, "PA", ci + 1, si + 1, req),
                pkt(u + rtt_s, dst, src, dport, sport, "PA", si + 1, ci + 1 + len(req), rsp),
                pkt(u + rtt_s + rtt_c, src, dst, sport, dport, "A", ci + 1 + len(req), si + 1 + len(rsp))]
        if close:
            v = u + 0.05
            out += [pkt(v, src, dst, sport, dport, "FA", ci + 1 + len(req), si + 1 + len(rsp)),
                    pkt(v + rtt_s, dst, src, dport, sport, "FA", si + 1 + len(rsp), ci + 2 + len(req)),
                    pkt(v + rtt_s + rtt_c, src, dst, sport, dport, "A", ci + 2 + len(req), si + 2 + len(rsp))]
    return out

def flood(r, n, gap, spoof, answer, after, port=80):
    # after: None | "rst" (client RST) | "badack" (blind ACK, server RST) | "ack" (handshake completed)
    out = []
    for i in range(n):
        t = T0 + i * gap
        src = rnd_ip(r) if spoof else CLI
        sp = r.randint(20000, 60000)
        ci, si = r.getrandbits(32), r.getrandbits(32)
        out.append(pkt(t, src, SRV, sp, port, "S", ci))
        if answer:
            out.append(pkt(t + 0.0001, SRV, src, port, sp, "SA", si, ci + 1))
        if after == "rst":
            out.append(pkt(t + 0.0002, src, SRV, sp, port, "R", ci + 1))
        elif after == "badack":
            bad = (si + 1 + r.randint(1000, 2 ** 31)) & 0xffffffff
            out.append(pkt(t + 0.0002, src, SRV, sp, port, "A", ci + 1, bad))
            if answer:
                out.append(pkt(t + 0.0003, SRV, src, port, sp, "R", bad))
        elif after == "ack":
            out.append(pkt(t + 0.0002, src, SRV, sp, port, "A", ci + 1, si + 1))
    return out

r = random.Random(56)
save("browser-burst", [p for i in range(30)
     for p in full_conn(r, T0 + i * 0.001, CLI, SRV, 40000 + i, 443, rtt_c=0.02)])
save("busy-client", [p for i in range(60)
     for p in full_conn(r, T0 + i * 0.01, CLI, "203.0.113.%d" % (i + 1), 41000 + i, 443, rtt_s=0.03)])
save("tunnel-180ms", [p for i in range(200)
     for p in full_conn(r, T0 + i * 0.025, CLI, SRV, 20000 + i, 443, rtt_c=0.18)])
ps = []
for i in range(6):
    ci = r.getrandbits(32)
    for dt in (0, 1, 3, 7):
        ps.append(pkt(T0 + i * 0.002 + dt, CLI, SRV, 42000 + i, 443, "S", ci))
save("dead-server", ps)
ps = []
for i in range(80):
    ci = r.getrandbits(32)
    ps += [pkt(T0 + i * 0.025, CLI, SRV, 43000 + i, 8443, "S", ci),
           pkt(T0 + i * 0.025 + 0.0001, SRV, CLI, 8443, 43000 + i, "RA", 0, ci + 1)]
save("refused-port", ps)
save("slow-path-busy", [p for i in range(900)
     for p in full_conn(r, T0 + i / 300.0, rnd_ip(r), SRV, r.randint(20000, 60000), 443,
                        rtt_c=0.7, close=False)])
save("flood-spoofed", flood(r, 600, 0.001, True, True, None))
save("flood-silent-server", flood(r, 600, 0.001, True, False, None))
save("flood-blind-ack", flood(r, 600, 0.001, True, True, "badack"))
save("flood-blind-ack-oneway", flood(r, 600, 0.001, True, False, "badack"))
save("flood-20-per-s", flood(r, 200, 0.05, False, True, "rst"))
save("flood-10-per-s", flood(r, 200, 0.1, False, True, "rst"))
save("flood-5-per-s", flood(r, 100, 0.2, False, True, "rst"))
save("flood-200-per-s", flood(r, 400, 0.005, False, True, "rst"))
save("connection-flood", flood(r, 600, 0.001, False, True, "ack"))
```

A few random source ports repeat inside one flood, so the census counts 596 or 398 distinct connections where 600 or 400 SYNs were sent.

## Handshake census

`handshake-census.txt` comes from a scapy script that reads each capture and counts, per trace: connections (first SYN of each address and port pair), completed handshakes (a client ACK whose acknowledgment number is the server's SYN/ACK sequence number plus one), uncompleted ones and how they ended, and the connections to the busiest destination.
