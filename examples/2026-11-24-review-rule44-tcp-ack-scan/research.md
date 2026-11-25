# Research notes — rule 44, TCP ACK scan

Run date 2026-11-24. Engine: upstream mmt-security v1.2.20, built in a Linux container, no network. All counts below are alerts of rule 44 and come from `recall-guard.txt`, `candidates.txt` and `regression-diff.txt`.

## 1. The request

One sentence, no evidence (`brief.md`). `validate_feedback.py --from-text` turned it into `feedback.json` (rule 44, type `false_positive`); the file validates with 4 warnings, all `MISSING_EVIDENCE`. `report.source` is `lab_reproduction`: everything measured here is a lab reproduction of the field case in issue #48, not field data.

## 2. What the rule does

`rules/44.TCP_ACK_scan.upstream.xml`, four events in two nested `THEN` operators, each window 10 ms:

1. a packet with `tcp.flags == 16` (ACK and nothing else);
2. another one, same `ip.src` and `ip.dst`, other `tcp.dest_port`;
3. another one, third destination port;
4. another one, fourth destination port.

Assumptions that can misfire:

| # | Assumption in the rule | Why it can be wrong |
|---|---|---|
| a | An ACK-only packet is a probe. | It is the most common TCP packet. Every established connection sends them. `tcp.flags == 16` also matches data segments sent without PSH. |
| b | Four destination ports from one source to one destination means four scanned services. | A server answering four connections of one client sends to four client ports. The rule does not know who opened the connection. |
| c | No connection exists behind the ACK. | The rule keeps no connection state: no handshake, no earlier payload, nothing. |
| d | 10 ms is too fast for normal traffic. | Parallel connections of one application are acknowledged within microseconds of each other. |

## 3. Evidence ladder

| Rung | What was used |
|---|---|
| 1 — traces supplied with the request | none |
| 2 — stock check captures | the whole set (36 checks). Rule 44 alerts on one: `29.http_0.9`, 2 alerts. No check carries rule 44 as an attack. |
| 3 — lab captures | `nmap-ack-scan` (attack), `keepalive-http` (benign), five other nmap scan types (must stay silent) |
| 4 — crafted / edited | `keepalive-no-handshake` (EDITED), six crafted ACK-scan variants, `https-midstream` and `https-midstream-oneway` (CRAFTED) |

Details and recipes: `traces.md`.

## 4. Reproduction with the original rule (BEFORE)

| Trace | Kind | Alerts |
|---|---|---|
| `nmap-ack-scan` | attack | 97 |
| `keepalive-http` | benign | 10 |
| `keepalive-no-handshake` | benign | 10 |
| `https-midstream` | benign | 317 |
| `https-midstream-oneway` | benign | 317 |
| `29.http_0.9` (stock check) | benign | 2 |
| every crafted ACK-scan variant | attack | 97 each |
| SYN, FIN, Maimon, NULL, XMAS scans | other rules' traffic | 0 each |

The complaint is reproduced. The handshake makes no difference to the original rule: 10 alerts with it, 10 without it. On the stock check the two alerts name the web server as source and four client ports as destinations (section 9), the shape of the field case.

## 5. Root cause

Class `missing_state`, with `direction_or_initiator` as the second half of the same defect. The rule treats each ACK-only packet as a probe and has no notion of a connection, so it cannot tell an ACK that belongs to a running connection from an ACK sent to a port where nothing exists. Because it also ignores who opened the connections, the side with one fixed port (the server) looks like a scanner sweeping the ports of the other side.

Not a threshold problem: 4 packets in 10 ms is reached by any four parallel streams, and raising it only moves the number.

## 6. Discriminators, and how each is evaded

| Discriminator | What it would do | Evasion or cost |
|---|---|---|
| Well-known source port (ignore ACKs from ports below 1024) | Removes server-to-client ACKs. Stateless. | The scanner picks its source port: `nmap -sA -g 443`. Measured: candidate A. Also misses servers on high ports (8443, 8080). |
| Handshake seen (SYN from the other side earlier) | Marks the connection as real. | Useless alone in the reported case: the probe never saw the handshake. A scanner can send a SYN first. Used as one of the two marks in candidate C. |
| The target's RST answer | A scan of unfiltered ports draws RSTs; benign ACKs do not. | A filtered or silent target sends nothing, and the scan goes unseen. Measured: candidate B. A benign RST in the window brings the false positive back (not measured). |
| Source-port fan-out vs destination-port fan-out | — | Does not separate the two cases: the scanner and the server both use one source port and many destination ports. Not built. |
| Destination port below the ephemeral range | Client ports are high, scanned services mostly low. | Scan the high ports. The stock nmap scan already loses alerts. Measured: candidate D. |
| Pure ACK with no earlier payload on the connection | An ACK on a connection that already carried data is ordinary. Needs a table of connections. | A scanner sends one payload segment first on each port pair ("priming"). Measured: candidate C. ACKs seen before any payload (capture start, one-way mirror) still count. Memory and a function call per TCP packet. |

## 7. Candidates measured

Same traces, same labels, `recall_guard.sh`; full lines in `candidates.txt`. Format: before → after.

| Trace | Kind | A source port ≥ 1024 | B RST answer required | C connection memory | D destination port < 32768 |
|---|---|---|---|---|---|
| `nmap-ack-scan` | attack | 97 → 97 | 97 → 97 | 97 → 97 | 97 → 90 |
| `ack-scan-sport443` | attack | 97 → 0 | 97 → 97 | 97 → 97 | 97 → 97 |
| `ack-scan-silent` | attack | 97 → 97 | 97 → 0 | 97 → 97 | 97 → 97 |
| `ack-scan-sport443-silent` | attack | 97 → 0 | 97 → 0 | 97 → 97 | 97 → 97 |
| `ack-scan-payload` | attack | 97 → 97 | 97 → 97 | 97 → 97 | 97 → 97 |
| `ack-scan-primed` | attack | 97 → 97 | 97 → 97 | 97 → 97 | 97 → 97 |
| `ack-scan-primed-silent` | attack | 97 → 97 | 97 → 0 | 97 → 0 | 97 → 97 |
| `keepalive-http` | benign | 10 → 0 | 10 → 0 | 10 → 0 | 10 → 0 |
| `keepalive-no-handshake` | benign | 10 → 0 | 10 → 0 | 10 → 0 | 10 → 0 |
| `https-midstream` | benign | 317 → 0 | 317 → 0 | 317 → 0 | 317 → 0 |
| `https-midstream-oneway` | benign | 317 → 0 | 317 → 0 | 317 → 37 | 317 → 0 |
| five other scan types | silent | 0 → 0 | 0 → 0 | 0 → 0 | 0 → 0 |
| Guard verdict | | PARTIAL (RECALL_LOSS) | PARTIAL (RECALL_LOSS) | PARTIAL (RECALL_LOSS, FP_REMAINS) | PARTIAL (RECALL_LOSS) |

How each candidate was written:

- **A** — `(tcp.src_port >= 1024)` added to the four events.
- **B** — the four original events, then a fifth: a RST (`tcp.flags` 4 or 20) from the scanned address back to the scanner within 10 ms.
- **C** — an embedded C function keeps a table of connections on which a SYN or a payload segment was seen; an ACK counts only when its connection is not in the table; a RST removes the connection.
- **D** — `(tcp.dest_port < 32768)` added to the four events.

Choice: **C**. No candidate is clean, so the choice is about who controls the miss.

- A is defeated by one option of the stock scanner (2 traces lost). Rejected.
- B is silent on every benign trace, but loses every scan of a target that does not answer (3 traces lost). An ACK scan is run to map a firewall, so silent ports are the normal case. Rejected.
- D loses alerts on the unmodified nmap scan (97 → 90) and is defeated by scanning high ports. Rejected.
- C keeps all alerts on the stock scan, the source-port-443 scan, the silent target, the payload variant and the primed scan against an answering target. It loses one trace, which needs a purpose-built scanner and a silent target. It leaves 37 false alerts on the one-way trace, where the original gives 317.

## 8. Notes on the chosen rule

- The function is called by event 1 on every TCP packet, so the table sees SYNs and payload segments too. Events 2–4 call it again for the same packet; the answer of the last packet is cached by `meta.packet_index`, so one packet gets one answer however many rule instances test it.
- A probe that carries payload still counts when it is the first packet of its port pair (`ack-scan-payload`, 97 → 97), then marks the pair.
- A RST clears the mark. This is why `ack-scan-primed` still alerts: the target's RST to the priming segment clears the pair before the probe arrives.
- The table has 65536 slots, direct-mapped, no expiry, no lock. A colliding connection replaces the older one. With several engine threads the table is shared; a race can only flip one mark.
- Embedded C compiles with `-Werror`; no GNU extension; no allocation.
- Run time and memory under load were not measured.

## 9. Stock checks

`regression_snapshot.sh` before and after, 36 checks, 95 rules. `regression_diff.py`: no alert line of any other rule changed. Rule 44 appears on one check.

| Check | Class | Before | After | Justification |
|---|---|---|---|---|
| `29.http_0.9` | benign | 2 | 0 | The capture is one client opening 8 ordinary HTTP connections to one web server, handshakes included. Both alerts name the web server (port 80) as source and four client ports as destinations: the server's ACKs to its own client. No scan is in the capture. Upstream's expected output has these two lines baked in; they are false positives. |

An upstream pull request has to update `check/expect/29.http_0.9.csv` (drop the two rule-44 lines).
