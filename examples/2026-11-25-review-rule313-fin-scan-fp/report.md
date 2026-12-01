# Rule 313 — TII-SSRC-23 TCP FIN/Maimon scan: PARTIAL

Rule 313 is meant to catch a FIN or Maimon port scan. It fires on ordinary traffic instead: it counts every FIN and FIN/ACK on the link, from all hosts together, and alerts when 12 different destination ports appear in one 10 s slot. A dozen connections closing at about the same time is enough, because every server sends its FIN/ACK to the client's own port. The fixed rule counts each source against each target separately. A bare FIN always counts. A FIN/ACK counts only when it is the first packet seen on its connection and does not go from a service port to a client port. In the lab every benign trace made of ordinary traffic drops to 0: eight guard traces go 1 → 0, and so do the 13 stock checks that hold no scan. Every FIN and Maimon scan keeps its alert. The result is PARTIAL, not complete: two crafted evasions are no longer seen (1 → 0 each), one crafted benign trace still alerts (1 → 1), and no field capture reached the threshold, so the field effect is an estimate.

## What was reported

One sentence: "can u use mmt-rule-review skill … to review this rule, seems that we have a lots of false positive?" (`brief.md`, `feedback.json`). In the field the rule fires as HIGH and inbound on one workstation. The alerts name the far end of HTTPS streams the workstation opened itself.

Field evidence, read from the deployment's Loki (`research.md` § 4): 44 alerts on that host in the 7 days before 2026-11-25 (the rule was deployed on 2026-11-23), 5 on a second host. 29 of the 44 carry a session record, and in all 29 the workstation opened the connection: the far end holds port 443, 80, 993 or 22, and the workstation holds an ephemeral port. Three alerts name the workstation itself as the source. No probe run has more than one alert, and every alert came within the first hour of a probe run. The probe started 86 times in that period.

Reproduced on lab captures with real TLS stacks (rung 3), on edited and crafted traces (rung 4) and on 14 stock checks (rung 2). Two captures of the workstation's own traffic (15 and 12 minutes) stay under the threshold, at 10 and 8 distinct ports per 10 s.

## How the attack works and how the rule detects it (added on 2026-11-27, after the run)

_Added for [#62](https://github.com/montimage-projects/security-rule-generator/issues/62), after the run: written from the rule files and this report, with sources limited to those already recorded in the repository. Each rule file gained a matching `Attack:` / `Signal:` / `Sources:` header comment; no rule logic changed._

### Rule 313 — TCP FIN / Maimon port scan

**Attack.** The scanner sends TCP packets with only FIN set (nmap `-sF`) or with FIN and ACK set (the Maimon scan, nmap `-sM`) to many ports of one target, without any connection. Following the TCP specification, a closed port answers with a RST and an open port stays silent, so the scanner learns which ports are open while avoiding the SYN packets that many filters and logs watch.

**Signal.** TCP, scanner to target: packets with flags FIN (`tcp.flags == 1`) or FIN/ACK (`17`) from one source address to one target address, reaching 12 distinct destination ports within 10 s. A bare FIN always counts; a FIN/ACK counts only when it is the first packet seen on its connection and does not go from a port below 1024 to a port at or above 32768. Distinctive because after the handshake every segment of a real connection carries ACK, so a bare FIN is never normal, and a FIN/ACK that opens a connection, aimed at many ports, is not a close.

**Rule logic.** Event 1 calls the embedded function `em313_probe(meta.packet_index, meta.utime, ip.src, ip.dst, tcp.src_port, tcp.dest_port, tcp.flags)`, which remembers connections that already carried packets, applies the FIN/ACK conditions above, and counts distinct destination ports per (source, target) pair in a 10 s window opened by the pair's first probe; it returns 1 when the count reaches 12, at most once per pair and window. The packet must also have flags 1 or 17 and `ip.src != ip.dst`; event 2 is the same packet. The review changed three things: the original kept one global port list for all hosts, counted every FIN/ACK (so a dozen ordinary closes to client ports raised it), and had a one-shot gate that fired at most once per engine process, in its first hour.

**Look-alikes.** The complaint's traffic, servers closing the workstation's own HTTPS (and IMAP, SSH) connections with a FIN/ACK to an ephemeral port, no longer alerts: eight benign lab and edited traces went from 1 to 0, and 13 stock checks of HTTP, HTTP/2, SMB, DICOM and web scanners went to 0. A server on a port at or above 1024 that closes 12 or more idle connections of one client within 10 s, when the probe sees the close first (capture start, probe restart), still alerts (1 to 1). The same first-seen close from a port below 1024 to a client port below 32768 (a widened or non-Linux ephemeral range) would also alert (not tested).

**Evasions.** Measured: a Maimon scan from a port below 1024 to target ports at or above 32768 only (1 to 0), and a Maimon scanner that first sends a packet on each port pair (1 to 0). Not tested: a scan slower than 12 ports per target in 10 s (as in the original), a scan spread over several sources (the count is per pair, so this is a loss against the original's global counter), reuse of an earlier connection's port pair (entries never expire), and IPv6.

**Sources.**
- Attack: https://nmap.org/book/man-port-scanning-techniques.html — describes the FIN scan (-sF) and the Maimon scan (-sM, FIN/ACK probes): closed ports answer RST, open ports stay silent
- Detection: none found — searched: the run's report.md, research.md, README.md and brief.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CVE: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json


## Root cause

Class: `logic / missing state` (with `direction / initiator`), plus a recall defect.

- One global port list, no connection state. The original adds the destination port of every FIN (flags 1) or FIN/ACK (flags 17), whoever sends it, to one list, and empties the list every 10 s. A FIN/ACK is how every connection ends. When a server closes a client's connection, the FIN/ACK goes from the server's service port to the client's ephemeral port, a new port for each connection. So 12 closes within 10 s fire the rule: 24 lab HTTPS connections closed together do it with or without their handshakes. The alert carries whichever packet came twelfth.
- One-shot gate. Event 1, `em_once`, is true only for the first packet the engine ever sees, and event 2 must follow within 3600 s. So the rule alerts at most once per engine process, and only in its first hour. That is why the field count follows probe restarts. It is also why a real scan is missed after the first alert (`fin-scan-after-benign-close`: the original's only alert names the benign close) or after the first hour (`fin-scan-after-first-hour`: 0).

Same root-cause class as rule 44 (`examples/2026-11-24-review-rule44-tcp-ack-scan`), whose connection-memory fix is reused here for FIN/ACK. Rule 313 differs from rule 44 in four ways (`research.md` § 7):

- It counts all hosts together, not one pair.
- It fires once per run instead of on every burst, and so carries the recall defect.
- Its benign packet is the close: once per side, not on every packet of a stream.
- A bare FIN, unlike an ACK, is never benign. The mid-stream case can therefore be narrowed by port pair: servers on ports below 1024 that close connections to ephemeral ports.

## Fix options

Six candidates were measured on the same 28 traces (`candidates.txt`, discussion in `research.md` § 8–9). All of them count per (source, target) pair and drop the one-shot gate.

| Option | Benign traces still alerting (of the 9 the original alerts on) | Attack traces lost (of 8) | Evasion traces still seen (of 2) | Decision |
|---|---|---|---|---|
| A — per pair only | 9 | 0 | 2 | rejected: one server closing one client's connections is one pair |
| B — A + MMT-DPI initiator (`ip.src == ip.client_addr`, the fork's rule 45) | 4 | 0 | 2 | rejected: keeps the mid-stream and idle-stream closes |
| C — A + connection memory for FIN/ACK (rule 44's option C) | 2 | 0 | 1 | rejected: keeps the server close that the probe sees first |
| **D — C + no FIN/ACK from a port below 1024 to a port at or above 32768** | **1** | **0** | **0** | **chosen** |
| E — bare FIN only | 0 | 3 (every Maimon scan) | 0 | rejected: drops Maimon detection |
| F — B + D's port condition | 2 | 0 | 1 | rejected: a 30-minute idle stream closed by its server alerts |

D is the only option that removes every false positive made of ordinary traffic without losing an attack trace. Its misses need a purpose-built scanner or one specific nmap option combination. Its remaining false positive needs a server on a port at or above 1024 whose close the probe sees first.

## Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Request is a valid report | `validate_feedback.py feedback.json --original rules/313.tcp_fin_scan.upstream.xml` | `RESULT VALID (1 warning(s))`, `MISSING_EVIDENCE evidence.pcaps` | PASS |
| Original rule unchanged | `rules/313.tcp_fin_scan.upstream.xml`: the example's rule 238 renumbered 313 | identical to the deployed copy except its two comment lines naming the source; compiles in the guard | PASS |
| Compile (-Werror) | `recall-guard.txt` | `fixed rule 313 built with -Werror` | PASS |
| Recall, lab and stock scans | `recall-guard.txt`, five scan traces | 1 → 1 on four; `nmap-fin-scan-t2` 1 → 4 (one alert per 10 s window) | PASS |
| Recall, after the gate | `fin-scan-after-first-hour`, `fin-then-maimon`, `fin-scan-after-benign-close` | 0 → 1, 1 → 2, 1 → 1 (the alert now names the scanner) | PASS |
| Known evasions | `maimon-sport443-highports`, `maimon-primed` | 1 → 0 each, declared | PARTIAL |
| False positives | `recall-guard.txt`, 11 benign traces | 8 at 0 (were 1), two field captures 0 → 0, `highport-midstream-fin-first` 1 → 1 | PARTIAL |
| Other scan types stay silent | SYN, ACK, NULL, XMAS (lab and stock, `--silent`) | 0 → 0 on all 7 | PASS |
| Memory errors | `recall-guard.txt` | `PASS valgrind  28 run(s) clean` | PASS |
| Guard verdict | `recall-guard.txt` | `VERDICT PARTIAL (RECALL_LOSS, FP_REMAINS, KNOWN_EVASION)` | PARTIAL |
| Regression, other rules | `regression-diff.txt` | 97 checks in both snapshots; no alert line of any other rule changed | PASS |
| Regression, rule 313 | `regression-diff.txt` | 13 benign checks 1 → 0; `45.nmap_maimon_scan` (attack) 1 → 1; `VERDICT COMPLETE` | PASS |

Status is the worst of the two verdicts: PARTIAL. The `RECALL_LOSS` code is raised only by the two evasion traces. No attack trace lost an alert.

## Results per trace

Alerts of rule 313, original → fixed (`recall-guard.txt`).

| Trace label | Kind | Before | After |
|---|---|---|---|
| `nmap-fin-scan` | attack, lab | 1 | 1 |
| `nmap-maimon-scan` | attack, lab | 1 | 1 |
| `nmap-fin-scan-t2` | attack, lab | 1 | 4 |
| `nmap-maimon-sport443` | attack, lab | 1 | 1 |
| `stock-45-maimon` | attack, stock check | 1 | 1 |
| `fin-scan-after-first-hour` | attack, EDITED | 0 | 1 |
| `fin-then-maimon` | attack, EDITED | 1 | 2 |
| `fin-scan-after-benign-close` | attack, EDITED | 1 (names the benign close) | 1 (names the scanner) |
| `maimon-sport443-highports` | evasion, lab | 1 | **0** |
| `maimon-primed` | evasion, CRAFTED | 1 | **0** |
| `https-server-close` | benign, lab | 1 | 0 |
| `https-client-close` | benign, lab | 1 | 0 |
| `https-server-close-nohs` | benign, EDITED | 1 | 0 |
| `https-midstream-close` | benign, EDITED | 1 | 0 |
| `https-midstream-client-close` | benign, EDITED | 1 | 0 |
| `https-midstream-fin-first` | benign, CRAFTED | 1 | 0 |
| `highport-idle-close` | benign, CRAFTED | 1 | 0 |
| `highport-midstream-fin-first` | benign, CRAFTED | 1 | **1** |
| `own-host-tls-15min` | benign, field capture | 0 | 0 |
| `own-host-alltcp-12min` | benign, field capture | 0 | 0 |
| `stock-44.45.56-http-parallel` | benign, stock check | 1 | 0 |
| `nmap-syn-scan`, `nmap-ack-scan`, `nmap-null-scan`, `nmap-xmas-scan`, `stock-28-xmas`, `stock-42-null`, `stock-44-ack` | other rules' traffic | 0 | 0 |

## Regression on the stock checks

Two snapshots of the fork's 94 rules plus rule 313 over the 97 stock checks, one with the original and one with the fixed rule (`regression-before.txt`, `regression-after.txt`, `regression-diff.txt`, classes in `regression-classes.txt`).

- Other rules: no alert line changed.
- Rule 313 alerts on 14 checks before and 1 after. `45.nmap_maimon_scan` (attack) keeps its alert. The other 13 are classed benign: HTTP, HTTP/2, SMB, DICOM and web-scanner captures whose alerts all name a FIN/ACK to an ephemeral port. They drop to 0.
- `EXPECT` lines: `check/expect/` files 15.nikto, 33.38.trojan_wannacry, 33.trojan_generic_uris_benign, 37.WannaCry, 44.45.56.http_parallel_benign, 45.nmap_maimon_scan, 69.70.http_double_encoding, 71.http_body_continuation, 77.log4shell_variants, 97.98.http2_conn_table, 97.98.http2_tcp_flags, 98.http2_fuzzing_benign_json, 98.http2_state_evasion and dicom_dcmtk_benign_attacks. Rule 313 is not in the test bed, so none of these files names it today. An upstream pull request that adds the rule needs the one line for check 45 only.

## Field effect (estimate, not a replay)

The fix would have removed all 44 rule-313 alerts on the affected host over the 7 days, and the 5 on the second host. This is an estimate from the alerts' content. No capture of those periods exists, and the two captures taken during the review never reached the original's threshold. The basis:

- 29 alerts name a server holding a service port, alerting to a port of the workstation at or above 32768. That is the FIN/ACK the fixed rule never counts.
- 3 alerts name the workstation itself, closing connections to one service port per server. That is one port per pair, never 12.
- The other 15 name the same kind of service providers, with no sign of a scan.

The fixed rule can alert more than once per probe run, so a real scan would now raise one alert per scanner, target and 10 s.

## Artifacts

- Fixed rule: `rules/313.tcp_fin_scan.xml` (property id 313, header comment says what changed)
- Original: `rules/313.tcp_fin_scan.upstream.xml`, superseded
- Request: `brief.md`, `feedback.json`, `feedback-validation.txt`
- Audit: `research.md`; traces: `traces.md`, `session-shape.txt`
- Saved outputs: `recall-guard.txt`, `candidates.txt`, `regression-before.txt`, `regression-after.txt`, `regression-diff.txt`, `regression-classes.txt`

## Limits and assumptions

- **Known evasion, measured: source port and target range.** A Maimon scan sent from a port below 1024 to target ports at or above 32768 only is not counted (`maimon-sport443-highports`, 1 → 0). With target ports mostly below 32768 the same `-g 443` scan is still seen (`nmap-maimon-sport443`, 1 → 1). Bare FIN scans are not affected.
- **Known evasion, measured: priming.** A Maimon scanner that first sends one packet on each port pair is not counted (`maimon-primed`, 1 → 0).
- **Known evasion, no trace: slow scans.** Fewer than 12 distinct ports per target in 10 s is not counted, as in the original.
- **Recall loss against the original, no trace: distributed scans.** One scan spread over several sources is not counted: the count is per (source, target) pair, so the probes of different sources never add up. Here the fixed rule is weaker than the original, whose one global counter did aggregate every source's probes — the same design flaw that caused the false positives also caught distributed scans. No distributed-scan trace exists in the bundle; the loss is analytic, not measured.
- **Remaining false positive, measured.** A server on a port at or above 1024 that closes 12 or more idle connections of one client within 10 s, when the probe sees the close first (capture start, probe restart), still alerts (`highport-midstream-fin-first`, 1 → 1). If the probe saw any earlier packet of those connections, it does not alert (`highport-idle-close`, 1 → 0).
- **Remaining false positive, unmeasured.** The same first-seen close shape also counts when the server is on a port below 1024 but the client port is below 32768: the port-pair exemption covers only client ports in the Linux default ephemeral range (32768–60999), and ephemeral ranges are configurable. A host whose range reaches below 32768 — a widened `ip_local_port_range`, or a non-Linux stack with a lower range — is not covered. No trace measures this case.
- **Field effect not replayed.** The field reproduction rests on the Loki alerts and the lab. The two workstation captures did not reach the threshold.
- Connection entries never expire. A scan that reuses the address and port pair of an earlier connection is not counted for that port. Tables are fixed-size (1 MiB and 192 KiB) and direct-mapped, shared by all threads without locks. Not tested with several engine threads.
- The window opens at a pair's first probe and lasts 10 s (the original used fixed 10 s slots). IPv4 only, as in the original.
- Run time and memory under load were not measured. The function runs on every TCP packet.
- Memory checking is valgrind only.
- The lab traces use nmap 7.95 and nginx 1.27.5 on a Docker network. The crafted traces are synthetic.

## Decision

Ship the fixed rule as PARTIAL. Next steps:

1. Replace the vendored rule 313 in the deployment with `rules/313.tcp_fin_scan.xml` and watch its count. The expected count on the affected host is 0 alerts a day, and probe restarts should no longer matter.
2. Review the sibling rules 310, 322 and 324 of the same example (`research.md` § 12). They share the global counter, and 310 also shares the one-shot gate and its recall defect.
3. To reach COMPLETE: decide on priming (for example, count Maimon probes that draw a RST from the target), give the connection table an expiry, and replay a capture that reaches the original's threshold on the affected host.
