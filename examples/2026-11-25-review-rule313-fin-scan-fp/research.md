# Research notes — rule 313, TCP FIN/Maimon scan

Run date 2026-11-25. Test bed: the mmt-security fork at 1f4a603 (1.2.22), the commit the affected probe runs, built in an Ubuntu 24.04 container with MMT-DPI 1.10.3 (the probe's DPI version), no network. All alert counts below come from `recall-guard.txt`, `candidates.txt` and `regression-diff.txt`; field counts come from the deployment's Loki, read only.

## 1. The request

One sentence, no evidence (`brief.md`). `validate_feedback.py --from-text` read it as rule 313, type `false_positive`. The review then wrote the richer `feedback.json` (origin `generated`, the Loki counts summarised, two alerts as samples with the monitored network's addresses replaced by documentation addresses); it validates with one warning, `MISSING_EVIDENCE evidence.pcaps` (`feedback-validation.txt`).

## 2. The original and its baseline

Origin `generated`: the original is fetched from this repository, `examples/2026-11-19-tii-ssrc-23/mmt-rules/238.tcp_fin_scan.xml`, and renumbered 238 → 313 (property id and the comment's first line), as the deployment did. The deployed copy is identical to it except for two comment lines naming its source; it was compared and not compiled. The test bed defines no rule 313 (`grep property_id="313"` finds nothing), so the regression snapshots add the rule to the stock set (`--add`).

## 3. What the rule does

`rules/313.tcp_fin_scan.upstream.xml`, one `THEN` property with `delay_max` 3600 s:

1. event 1, `#em_once(meta.utime)`: true for the first packet the rule ever sees, false for every later one (a static flag);
2. event 2, a packet with `tcp.flags` 1 (FIN) or 17 (FIN/ACK) and `#em_scan_fanout(tcp.dest_port, meta.utime, 12, 10)`: a static list of the destination ports of every such packet, emptied when `tv_sec / 10` changes; true when the list reaches 12 ports.

| # | Assumption in the rule | Why it is wrong |
|---|---|---|
| a | A FIN or FIN/ACK is a probe. | FIN/ACK is how every TCP connection ends, once per side. Only the bare FIN (flags 1) is never sent by a real stack on a connection: after the handshake every segment carries ACK. |
| b | Twelve destination ports means one scanner sweeping one target. | The port list is global: every host's FIN-family packets, to any destination, go into one list. A server closing a client's connection sends its FIN/ACK to the client's ephemeral port, a new port each time. |
| c | The packet that completes the count is the scanner's. | The alert carries the twelfth packet's addresses, whoever sent it. In the field it is usually a server of the host's own HTTPS streams, sometimes the host itself. |
| d | Firing once is enough. | The one-shot gate lets the rule alert at most once per engine process, and only within 3600 s of the first packet. Every later scan is missed. |

## 4. Field evidence (rung 1, read from Loki)

Read only, `{kind="alert", origin="live"} | rule_id="313"` over the 7 days before 2026-11-25 (the rule was deployed on 2026-11-23), plus the probe's `startup` reports.

- 44 alerts on the affected host (9 on 2026-11-23, 30 on 2026-11-24, 5 on 2026-11-25), 5 on a second host of the same deployment. All HIGH.
- Sources on the affected host: the coding-agent CLI's Google Cloud server 12, GitHub 5, the host itself 3, 15 other cloud, CDN, mail and messaging servers 24.
- 29 of the 44 carry a session record (`x-mmt-session`, added by the deployment's relay). In all 29 the far end holds a service port (443 ×20, 80 ×6, 993 ×2, 22 ×1) and the host an ephemeral port (all ≥ 32768): connections the host opened. In one of them MMT-DPI had taken the server for the client (it saw the server's packet first). The other 15 carry no session record; their sources are the same kind of service providers.
- Every one of the 49 alerts came less than 3307 s after a probe start, and no probe run has more than one. The affected host's probe started 86 times in that period (development restarts): the alert count follows the restarts, not the traffic. Five alerts came in the same second as a probe start, probably when connections of the restarted stack closed together.

The complaint is real and its shape is clear from the alerts alone: one alert per probe run, naming a server of a connection the host opened.

## 5. Reproduction (BEFORE)

| Trace | Kind | Original |
|---|---|---|
| `https-server-close`, `https-client-close` (lab, real nginx and Python TLS) | benign | 1, 1 |
| the same without handshakes, or seen only from the close (EDITED) | benign | 1 each |
| `https-midstream-fin-first`, `highport-idle-close`, `highport-midstream-fin-first` (CRAFTED) | benign | 1 each |
| `stock-44.45.56-http-parallel` (stock check) | benign | 1 |
| 13 more stock checks that hold no scan (HTTP, HTTP/2, DICOM, SMB captures) | benign | 1 each (`regression-diff.txt`) |
| `own-host-tls-15min`, `own-host-alltcp-12min` (field captures) | benign | 0, 0 |
| every FIN and Maimon scan (lab, stock) | attack | 1 each |
| `fin-scan-after-first-hour` | attack | 0 |
| `fin-scan-after-benign-close` | attack | 1, but the alert names the server close; the scan itself is missed |
| SYN, ACK, NULL, XMAS scans | silent | 0 each |

The complaint is reproduced on real TLS stacks: 24 connections closed together are enough, with or without their handshakes. On the stock set the original alerts on 14 of 97 checks, and only one of them (45, `nmap -sM`) holds a scan. The two field captures did not reach the threshold (at most 10 and 8 distinct ports per 10 s bucket); the field rate of one alert per probe run is explained in section 4.

## 6. Root cause

Class `logic / missing state`, with `direction / initiator` as the second half of the same defect, and a recall defect beside it:

- The rule keeps one global port list and no connection state. It cannot tell a FIN/ACK that closes a connection from one sent to a port where nothing exists, and it mixes all hosts together. Twelve ordinary closes in one 10 s slot — servers closing a client's streams, the client closing its own — fire it, and the alert names whichever packet came twelfth.
- The server's close goes from its service port to the client's ephemeral port: the side that never opened the connection looks like a scanner sweeping the client's ports.
- The one-shot gate (event 1 true once, 3600 s window) caps the damage at one alert per probe run but makes the rule blind to every scan after its first alert, or after the first hour.

Not a threshold problem: the benign traces reach 24 ports, the scans 100; any threshold low enough for a scan is reached by a burst of closes.

## 7. How rule 313 differs from rule 44

Rule 44 (`examples/2026-11-24-review-rule44-tcp-ack-scan`) is the same class — a scan rule that counts a flag value every established connection carries — and its fix pattern (option C, remember the connections already seen) is reused here for FIN/ACK. The differences:

| | Rule 44 (ACK scan) | Rule 313 (FIN/Maimon scan) |
|---|---|---|
| Who is counted | one (source, target) pair, 4 ports in 10 ms | every host on the link together, 12 ports per 10 s slot |
| How often it fires | on every qualifying burst (thousands of alerts) | once per engine run (one-shot gate): counts follow probe restarts |
| Recall defect of its own | none | blind after its first alert or its first hour |
| The benign packet | any ACK, on every packet of a stream | the close, once per side per connection |
| Clean split by flags | none: the ACK probe looks like any ACK | yes: a bare FIN is never benign, only FIN/ACK needs care |
| Mid-stream residual | ACKs before the stream's first payload (317 → 37 on a one-way trace) | only FIN/ACKs at capture start from servers on ports ≥ 1024, or toward client ports below 32768: the port-pair condition removes the common case (servers on 443/80/993/22 closing toward Linux default ephemeral ports) |
| Source-port condition | rejected alone (option A: the scanner picks its source port) | kept, but only together with an ephemeral destination port and only for FIN/ACK: the scanner must pick a service source port and scan only ports ≥ 32768 |

## 8. Discriminators, and how each is evaded

| Discriminator | What it does | Evasion or cost |
|---|---|---|
| Per-pair count instead of global | Unrelated hosts no longer add up; the alert names the real scanner. | A scan spread over several sources no longer aggregates — a recall loss against the original, whose global counter did add up every source's probes. Candidate A alone keeps every benign alert: one server closing 24 connections of one client is one pair. |
| Drop the one-shot gate | Each scan alerts. | More alerts on a slow scan (T2: 1 → 4, one per 10 s window). Needs care for engine load: the original used the gate after a chain design hung on floods; the fixed rule creates an instance only on the packet that reaches the threshold. |
| Bare FIN always counts | No real stack sends FIN without ACK on a connection. | None found. |
| FIN/ACK only as the first packet of its connection (connection memory) | A close of a connection whose earlier packets the probe saw is not a probe. | Priming: the scanner sends one packet first on each port pair (`maimon-primed`, 1 → 0). Streams whose close is the first thing the probe sees still count. Memory: a function call per TCP packet and a 1 MiB table. |
| MMT-DPI's initiator (`ip.src == ip.client_addr`, the fork's rule 45) | The same idea from DPI session state. | Catches priming, but DPI forgets idle sessions: a stream idle for 30 minutes then closed by its server counts again (`highport-idle-close`, candidates B and F: 1). Keeps the mid-stream cases (`https-midstream-close` and `https-midstream-fin-first`, B: 1 each). |
| FIN/ACK from a port below 1024 to a port at or above 32768 never counts | The server-close shape, on the ports where real servers live. | A Maimon scan with `-g <port below 1024>` limited to target ports ≥ 32768 (`maimon-sport443-highports`, 1 → 0). Servers on ports ≥ 1024 are not covered (`highport-midstream-fin-first` still 1), and neither are client ports below 32768: the exemption assumes the Linux default ephemeral range, and ephemeral ranges are configurable. |
| Ignore FIN/ACK entirely (candidate E) | Silences every close. | Loses every Maimon scan (3 attack traces 1 → 0); the fork's rule 45 covers Maimon with the same mid-stream weakness. |

## 9. Candidates measured

Six candidates, same 28 traces (`candidates.txt`). Every candidate counts per pair and has no one-shot gate.

| Candidate | Benign traces still alerting (of the 9 the original alerts on) | Attack traces lost | Evasion traces caught (of 2) |
|---|---|---|---|
| A — per pair only | 9 | 0 | 2 |
| B — A + DPI initiator | 4 | 0 | 2 |
| C — A + connection memory for FIN/ACK | 2 | 0 | 1 |
| **D — C + port-pair condition (chosen)** | **1** | **0** | **0** |
| E — bare FIN only | 0 | 3 (all Maimon) | 0 |
| F — B + port-pair condition | 2 | 0 | 1 |

Choice: **D**. It is the only candidate that removes every benign alert made of ordinary traffic and keeps every attack trace. Its one remaining false positive (`highport-midstream-fin-first`) needs a server on a port at or above 1024 that closes 12 or more idle connections of one client, at capture start, within 10 s. Its two misses need a purpose-built scanner (priming) or a specific combination of nmap options (service source port and only target ports ≥ 32768). E is clean on benign traffic but drops Maimon detection. F catches priming but brings back the idle-stream false positive on normal traffic, the field case. B and C leave the mid-stream server close, the case the probe restart produces.

## 10. Notes on the chosen rule

- Event 1 calls `em313_probe()` first in its expression, so the function sees every TCP packet and keeps the connection memory current; the flag tests follow. The verdict is cached per packet so a re-evaluation of one packet cannot count it twice. The cache key is the full call signature (packet index, time stamp, addresses, ports, flags), not `meta.packet_index` alone: each worker of a multi-threaded probe numbers its own packets, and two workers can hold different packets with the same index. In one worker the index is already unique per packet, so the wider key cannot change a single-threaded verdict — the measured numbers of this bundle stand — while in a multi-worker deployment the index-only key would have dropped or duplicated a worker's packet on every collision.
- Event 2 is the same packet (`delay_min` = `delay_max` = 0, as in the engine's documented rule 10). An instance is created only on the packet that brings a pair to 12 ports, so no instance waits and nothing grows with traffic.
- Window: a pair's window opens at its first probe and lasts 10 s; at most one alert per pair and window. A slow scan alerts once per 10 s (T2: 4 alerts over 40 s).
- Tables: 65,536 connection slots (16 bytes each) and 4,096 pair slots (48 bytes), direct-mapped through a MurmurHash3 finaliser. An earlier draft used multiply-xor hashing like rule 44's; for two addresses of one /24 it put both directions of the pair in one slot, and alternating FIN/ACKs reset each other (`https-client-close` 1 → 0 by accident in candidate A). The finaliser removed that; the numbers in this bundle are from the corrected version.
- No lock, no expiry: the tables are shared by all engine threads; a race can only lose or add one probe. A colliding entry replaces the older one.
- IPv4 only, like the original (`ip.src` is read as 4 bytes).
- Compiles with `-Werror`; valgrind clean on all 28 traces (`recall-guard.txt`).

## 11. Stock checks

`regression_snapshot.sh --add` before and after, 97 checks, the fork's 94 rules plus rule 313. `regression_diff.py`: no alert line of any other rule changed. Rule 313 alerts on 14 checks before and 1 after.

| Check | Class | Before | After | Justification |
|---|---|---|---|---|
| `45.nmap_maimon_scan` | attack | 1 | 1 | `nmap -sM`. The alert now names the scanner's FIN/ACK of the pair, as before. |
| `44.45.56.http_parallel_benign` | benign | 1 | 0 | 16 parallel HTTP connections closed by the server. |
| `15.nikto`, `33.38.trojan_wannacry`, `33.trojan_generic_uris_benign`, `37.WannaCry`, `69.70.http_double_encoding`, `71.http_body_continuation`, `77.log4shell_variants`, `97.98.http2_conn_table`, `97.98.http2_tcp_flags`, `98.http2_fuzzing_benign_json`, `98.http2_state_evasion`, `dicom_dcmtk_benign_attacks` | benign | 1 each | 0 each | Captures of other rules' traffic (web scanners, HTTP, HTTP/2, SMB, DICOM) with many ordinary connection closes and no FIN-family scan. Each alert names a FIN/ACK to an ephemeral port. |

Rule 313 is not part of the test bed, so no `check/expect` file names it: the `EXPECT` lines of `regression-diff.txt` list the checks where it fires today, for the day the rule is proposed upstream.

## 12. Sibling rules from the same example

Read, not replayed. The vendored copies 310–312 and 322–324 come from the same TII-SSRC-23 example.

| Rule | Design | Same flaw? |
|---|---|---|
| 310 `tcp_port_scan` (example 235) | the same one-shot gate and the same global port list, for bare SYN (flags 2), 20 ports per 10 s | Yes for the global count, the blame of the twentieth packet and the one-shot recall defect. Not for the server close: a server never sends a bare SYN. A host that opens connections to 20 different destination ports within 10 s fires it. 1 field alert in 7 days (second host). |
| 311 `tcp_xmas_scan`, 312 `tcp_null_scan` | one packet, flags 41 or 0, no count, no gate | No. They alert on every probe packet (about 100 alerts per 100-port scan): a volume issue, not this one. 0 field alerts. |
| 322 `sctp_init_scan` | any SCTP packet (`sctp.dest_port >= 0`), global count, 5 per 10 s slot | Same global-counter flaw, on another protocol: any 5 SCTP packets of any association fire it, not only INIT chunks. |
| 323 `icmp_discovery_scan` | one ICMP timestamp or address-mask request | No. |
| 324 `udp_port_scan` | ICMP port unreachable (3/3), global count, 20 per 5 s slot | Same global-counter flaw: unreachables of unrelated hosts add up. |

The fork's own rules 43 (bare FIN, per pair, 4 ports in 10 ms) and 45 (Maimon, per pair, `ip.src == ip.client_addr`) are not part of this review; candidate B measures rule 45's initiator condition and shows its mid-stream weakness, the one mmt-stack's decision 85 works around on the reporting side.
