# Traces

No capture is stored in this bundle. Each entry describes one trace label used in `recall-guard.txt`, `candidates.txt` and `session-shape.txt` (per-trace counts and pacing).
Rungs of the evidence ladder: 1 = supplied with the request (none here), 2 = stock check captures of the test bed, 3 = lab captures, 4 = crafted or edited.

## Lab captures (rung 3)

Made with cyberlab 1.4.0 on an isolated internal Docker network: one scanner/client container (Debian bookworm, nmap 7.93, Python 3) and one target running nginx 1.27 that listens only on TCP 80, no firewall. Captured in the target's network namespace, every TCP packet kept, 0 packets dropped. Scans use `nmap -n -Pn --top-ports 100` with the options below.

| Label | Kind for rule 40 | Content |
|---|---|---|
| `syn-t3` | attack | `nmap -sS`, default timing: 100 SYN probes to 100 ports within 2 ms, 99 RST/ACK answers and one SYN/ACK (port 80) that the scanner's kernel resets. 201 frames, 14.5 kB. |
| `syn-t4` | attack | `nmap -sS -T4`: same shape, 100 probes within 2 ms. 201 frames. |
| `syn-t5` | attack | `nmap -sS -T5`: same shape, 100 probes within 2 ms. 201 frames. |
| `syn-rate50` | attack (boundary) | `nmap -sS --max-rate 50`: 100 probes about 20 ms apart (15–21 ms), 2.0 s in all. 201 frames. The reported rate-capped miss. |
| `syn-t2` | attack (boundary) | `nmap -sS -T2`: 100 probes 400 ms apart (nmap's polite scan delay), 39.6 s in all. 201 frames. The reported slow-scan miss. |
| `browser-parallel` | benign | A browser-like client: 3 page loads 2 s apart, each opening 8 parallel keep-alive connections to TCP 80 and sending 4 GET requests on each: 24 connections, 96 requests, one destination port. 576 frames, 133 kB. |
| `service-check` | benign | A monitoring agent's TCP service checks (check_tcp style, connect then close) of ports 22, 25, 80, 443 and 3306, one check per second, 3 rounds 10 s apart: 15 SYNs to 5 ports, 12 RST answers, 3 completed handshakes. 45 frames. |
| `service-check-burst` | benign | The same 5 checks run back to back (all 5 within about 2 ms), 3 rounds 10 s apart. 44 frames. |
| `ack-scan` | must stay silent | `nmap -sA -T4`, 100 bare ACK probes, each answered by a RST. 200 frames. Another rule's traffic. |
| `fin-scan` | must stay silent | `nmap -sF -T4`, 100 FIN probes. 200 frames. |
| `xmas-scan` | must stay silent | `nmap -sX -T4`, 100 FIN+PSH+URG probes. 200 frames. |
| `null-scan` | must stay silent | `nmap -sN -T4`, 100 probes with no flag set. 200 frames. |

No lab capture holds two SYN probes with the same timestamp (`session-shape.txt`, "zero gaps 0" on every scan).

To regenerate an equivalent: a cyberlab mission with one nginx target and one generator image holding nmap and Python 3; run the scans and clients above; capture in the target's network namespace. An idle scan was not captured in the lab (it needs a zombie host); the stock check below covers it.

## Stock check capture (rung 2)

| Label | Kind | Content |
|---|---|---|
| `idle-scan-stock` | attack | The test bed's `47.idle_scan` check capture: an nmap idle scan, 44 frames, three hosts; 8 SYN-only frames, 3.6–4.4 ms apart. Rule 40 alerts on it (5) and it is classed `attack` in `regression-classes.txt`. |

## EDITED (rung 4)

| Label | Kind | Content |
|---|---|---|
| `syn-t4-coarse1ms` | evasion evidence | `syn-t4` with every timestamp truncated to a multiple of 1 ms, as a capture point with a millisecond clock records it. Packet bytes and order unchanged. The 100 SYN probes fall on 3 timestamps (25, 64 and 11 probes). 201 frames. Not a capture: it shows the first claim of the report, which no capture reproduced. |

Recipe: read the classic microsecond pcap, set each record's microsecond field to `usec - usec % 1000`, write it back (a 25-line standard-library Python script).
