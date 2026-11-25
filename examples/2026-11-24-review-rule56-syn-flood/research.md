# Audit notes — rule 56 (SYN flooding)

Test bed: mmt-security v1.2.20, clean upstream build, in a Linux container without network. Scapy 2.5.0, tshark 4.2.2, valgrind 3.22.0, gcc 13.3.0.
The original rule is the test bed's own `rules/56.syn_flooding.xml`; `rules/56.syn_flooding.upstream.xml` is a byte-identical copy.

## 1. What the original rule does

Four events, no embedded code:

1. a packet with `tcp.flags == 2` (SYN) from A to B;
2. within 50 ms, a packet with `tcp.flags == 18` (SYN/ACK) from B to A;
3. a second SYN/ACK from B to A;
4. within 50 ms of the third event, a third SYN/ACK from B to A; the second pair must follow the first within 100 ms.

In words: one SYN, then three SYN/ACKs from the same server address to the same client address in about 100 ms. The description says "Half TCP handshake without TCP RST".

## 2. Assumptions that can misfire (from reading the XML)

| # | Assumption in the rule | What is wrong with it | Tested with |
|---|---|---|---|
| 1 | Three SYN/ACKs to one client mean three half-open handshakes | Nothing checks that the client's ACK is missing. Three completed handshakes match. | every benign trace with parallel connections |
| 2 | The SYN/ACKs belong to the SYN of event 1 | Ports are never compared. Any three SYN/ACKs between the two addresses match. | same |
| 3 | "without TCP RST" | The logic never looks at RST. | `synflood` (every SYN/ACK is reset, the rule still fires) |
| 4 | The flood comes from one address | SYN/ACKs must go back to the address of event 1. A flood from spoofed addresses sends each SYN/ACK elsewhere. | `flood-spoofed` |
| 5 | The server answers | Without SYN/ACKs (full backlog, one-way capture) nothing matches. | `flood-silent-server` |
| 6 | A flood is at least three connections per 100 ms | Slower floods pass; three per 100 ms is also what a browser does. | `flood-20-per-s`, `flood-10-per-s`, `flood-5-per-s` |
| 7 | Exact flag values 2 and 18 | A SYN with ECN bits is not counted. | not tested |

Assumptions 1 and 2 give false positives. Assumptions 4, 5 and 6 give misses. The request only complains about the first kind; the audit found both.

## 3. Evidence ladder

Rung 1, supplied traces: none.

Rung 2, stock checks. Snapshot of the whole rule set over the 36 stock checks (`regression-before.txt`, `regression-diff.txt`). Rule 56 alerts on six checks: `10.http.port` 1, `15.nikto` 192, `29.http_0.9` 4, `30.31.nfs_upload` 1, `37.WannaCry` 24, `77.log4shel_ldap_uri_params_ev0_1request` 1. None of the 36 checks is a SYN flood, so there is no attack-side stock check for this rule. The census (`handshake-census.txt`) shows completed handshakes on all six: 4 of 4, 195 of 195, 8 of 8, 5 of 5, 23 of 25, 4 of 4. All six are candidate false positives, and 223 alerts of this rule are written into upstream's expected output.

Rung 3, lab captures. `synflood` is the only attack trace: 598 alerts with the original rule. The original also alerts on six lab traces that hold no SYN flood: `parallel-keepalive-http` 12, `browsing-6-parallel` 8, `six-http-gets` 4, `nikto-http-scan` 4, `hydra-ssh` 2, `h2-request-flood` 1. Every handshake in these six is completed (census). `nmap-syn-scan` gives 0.

Rung 4, crafted traces, one per open question: a larger browser burst, a client reaching many servers, a tunnel end point on a long path, a dead server, a refused port, a busy server on a very long path; floods at four rates, from spoofed sources, against a silent server, with blind ACKs, and one where the attacker completes the handshakes. Recipes are in `traces.md`.

The complaint is reproduced: 8 of the 13 traces without a SYN flood alert with the original rule (`recall-guard.txt`, column "before").

## 4. Root cause

Class: `missing_state`, with a `logic_error` (ports not tied, the RST of the description not checked).

The issue's guess is confirmed by measurement, not assumed: in every trace and check where the original fires outside a flood, the handshakes are completed. The rule cannot tell a completed handshake from a half-open one because it never follows a connection.

The same missing state causes the misses: `flood-spoofed` 0, `flood-silent-server` 0, `flood-blind-ack` 0, `flood-10-per-s` 0 with the original rule.

## 5. Candidates

All measured on the same 23 traces (`candidates.txt` for A and B, `recall-guard.txt` for C).

### A — raise the count (threshold only)

Same rule shape, more SYN/ACKs: A8 wants 7 SYN/ACKs after the SYN, A16 wants 15.

- A8: `parallel-keepalive-http` 12 → 4, `browser-burst` 28 → 24, `tunnel-180ms` 198 → 194. The boundary flood is lost: `flood-20-per-s` 198 → 0.
- A16: `parallel-keepalive-http` 12 → 0, but `browser-burst` 28 → 16 and `tunnel-180ms` 198 → 186. `flood-20-per-s` 198 → 0.
- Both still give 0 on the spoofed, silent-server and blind-ACK floods, and still alert on `connection-flood` (594 and 586).
- Evasion: send fewer SYNs per 100 ms than the count. Cost: none in performance.
- Rejected. No count separates a browser burst from a slow flood; the guard reports `THRESHOLD_UNBOUNDED`.

### B — tie the ports and require the client's RST (logic, no embedded code)

SYN, then SYN/ACK on the same port pair, then a RST from the client on that pair within 100 ms. One alert per reset half-open handshake.

- Sees every flood of the lab shape, at any rate: `synflood` 600, `flood-200-per-s` 400, `flood-20-per-s` 200, `flood-10-per-s` 200, `flood-5-per-s` 100.
- 0 on the spoofed, silent-server and blind-ACK floods: nobody sends the RST.
- False positives: `six-http-gets` 4 → 2 (not removed), `nmap-syn-scan` 0 → 1 (new). A single reset handshake is not a flood; a SYN scan of an open port looks the same.
- Evasion: do not send the RST (spoof the source, or filter the outgoing RSTs).
- Rejected. It detects the lab tool, not the attack.

### C — follow each handshake, count uncompleted ones per destination (state) — chosen

Embedded C keeps two fixed tables. A SYN opens an attempt. The client's ACK with the right acknowledgment number completes it. The rule alerts when one destination address and port holds 50 attempts that are still uncompleted after the grace time (250 ms), within a look-back of 8 s, whatever the source addresses. At most one alert per destination per second.

- Benign: 12 of 13 traces at 0. `slow-path-busy` goes 0 → 3: a new false positive.
- Attacks: 7 of 10 traces detected, against 4 of 10 for the original. New: `flood-10-per-s` 15, `flood-spoofed` 1, `flood-silent-server` 1, `flood-blind-ack` 1. Not seen: `flood-5-per-s`, `flood-blind-ack-oneway`. Lost: `connection-flood` 598 → 0.
- Alert counts drop on purpose: `synflood` 598 → 1, `flood-200-per-s` 398 → 2, `flood-20-per-s` 198 → 8. The original alerts once per SYN, the fix once per victim per second.
- Cost: one function call per IPv4 TCP packet, two table look-ups, about 300 KB of static memory. Run time was not measured.

### Discriminators and their evasions

| Discriminator | Used in C | Evasion or cost |
|---|---|---|
| Handshake completed (client ACK seen) | yes | The attacker completes the handshakes: a connection flood, which holds full connections, not half-open ones. `connection-flood` 598 → 0. |
| ACK must acknowledge the server's SYN/ACK | yes, when the SYN/ACK was seen | Without the server's packets in the capture any ACK is accepted, so a blind ACK after each spoofed SYN hides the flood: `flood-blind-ack-oneway` 0. With the server's packets it does not: `flood-blind-ack` 1. |
| Count of uncompleted attempts (limit 50 in 8 s) | yes | A flood under about 7 SYNs per second stays below the limit: `flood-5-per-s` 0. A lower limit or a longer grace time catches it (`tuning.txt`) and costs false positives or short floods. |
| Grace time (250 ms) | yes | Legitimate handshakes slower than the grace time count as uncompleted until their ACK arrives: `slow-path-busy` 0 → 3. A flood shorter than twice the grace time can end before it is counted (seen in `tuning.txt` with a 1000 ms grace time: 0 alerts on the three floods that last 2 s or less). |
| Per-destination scope (any source) | yes | Needed for spoofed floods. Cost: a busy server sums the slow handshakes of all its clients, see `slow-path-busy`. |
| Per-source scope (the original's) | no | Spoofed sources. |
| Client RST after the SYN/ACK | no (candidate B) | Do not send the RST. |
| Server RST before any SYN/ACK removes the attempt | yes | Keeps refused ports quiet (`refused-port` 0). A RST after a SYN/ACK does not remove it, so the blind-ACK flood is still counted. |

### Settings measured (`tuning.txt`)

| Setting | `slow-path-busy` | `synflood` | `flood-spoofed` | `flood-200-per-s` | `flood-20-per-s` | `flood-10-per-s` | `flood-5-per-s` |
|---|---|---|---|---|---|---|---|
| defaults (50, 250 ms) | 3 | 1 | 1 | 2 | 8 | 15 | 0 |
| limit 200 | 0 | 1 | 1 | 1 | 0 | 0 | 0 |
| limit 400 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| grace 1000 ms | 0 | 0 | 0 | 0 | 6 | 14 | 9 |
| limit 20, grace 1000 ms | 0 | 0 | 0 | 0 | 8 | 17 | 15 |

No single setting passes every trace. The defaults favour fast and medium floods.

## 6. Stock check classes

`regression-classes.txt`. All six are benign for rule 56: none holds a SYN flood.

- `10.http.port` benign — 4 connections, all completed.
- `15.nikto` benign — a web scan, 195 connections, all completed. Rule 15 still reports it.
- `29.http_0.9` benign — 8 connections, all completed.
- `30.31.nfs_upload` benign — 5 connections, all completed.
- `37.WannaCry` benign — 25 connections, 23 completed; the 2 unanswered SYNs are far below any flood.
- `77.log4shel_ldap_uri_params_ev0_1request` benign — 4 connections, all completed.

Result (`regression-diff.txt`): no other rule changes; the six checks go to 0 alerts of rule 56; verdict COMPLETE. After the fix `10.http.port` and `30.31.nfs_upload` have no alert line left at all (`regression-after.txt`: 0), so their only expected alert upstream was this false positive.

## 7. Not measured

- Run time and memory under load.
- Several engine threads (the tables are shared without locks).
- IPv6, and SYNs with ECN bits.
- Field traffic: the traffic of issue #48 was not available.
- A flood shorter than 0.5 s at the default settings.
