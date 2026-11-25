# Rule 44 — Probable TCP ACK/Window scan: PARTIAL

Rule 44 is meant to catch a port scan made of bare ACK packets. It also fired on ordinary traffic: a server acknowledging several connections of the same client looks the same to it. The fixed rule remembers which connections already carried a SYN or data and ignores ACKs on those. In the lab the false alerts drop to 0 on three of the four benign traces (10 → 0, 10 → 0, 317 → 0) and the nmap ACK scan keeps its 97 alerts. The result is PARTIAL, not complete: one crafted scan is no longer seen (97 → 0), one benign trace still alerts (317 → 37), and two evasions are known.

## What was reported

One sentence, no evidence: "review and fix the rule 44, there are so many false positive on long-lived HTTPS streams" (`brief.md`, `feedback.json`). The field case behind it is in issue #48: the alert names the server's packets of HTTPS streams the monitored machine opened itself, when the probe never saw the handshake.

This run is a lab reproduction of that case, not field data. The request came with no capture, so the review used the stock check captures, lab captures and traces crafted for the purpose (`traces.md`).

## Root cause

Class: `missing_state` (with `direction_or_initiator`).

The original rule alerts on four packets with `tcp.flags == 16` from one address to another, to four different destination ports, within 10 ms. It keeps no connection state and does not know who opened a connection. An ACK that belongs to a running connection counts like an ACK sent to a port where nothing exists. A server that acknowledges four client connections within 10 ms therefore raises the alert. The handshake plays no part: the original gives 10 alerts on the keep-alive trace with the handshakes and 10 without them.

## Fix options

Four candidates were built and measured on the same traces (`candidates.txt`; discussion in `research.md`).

| Option | Benign traces still alerting | Attack traces lost | Evasion | Decision |
|---|---|---|---|---|
| A — ignore ACKs from source ports below 1024 | 0 of 4 | 2 of 7 (both source-port-443 scans, 97 → 0) | the scanner chooses its source port | rejected |
| B — require a RST answer from the scanned host | 0 of 4 | 3 of 7 (all silent-target scans, 97 → 0) | a filtered target never answers | rejected |
| C — ignore ACKs on connections that already carried a SYN or payload | 1 of 4 (317 → 37) | 1 of 7 (primed scan of a silent target, 97 → 0) | a payload segment or SYN sent first on each port pair | **chosen** |
| D — count only destination ports below 32768 | 0 of 4 | 0 of 7 lost, but the nmap scan drops 97 → 90 | scan the high ports | rejected |

C is the only option whose misses need a purpose-built scanner. A and D are defeated by options of the stock scanner. B misses the ordinary case of a firewall that drops the probes.

## Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Request is a valid report | `validate_feedback.py feedback.json` | `RESULT VALID (4 warning(s))`, all `MISSING_EVIDENCE` | PASS |
| Original rule unchanged | `rules/44.TCP_ACK_scan.upstream.xml`, copy of the upstream file | compiles in the guard | PASS |
| Compile (-Werror) | `recall-guard.txt` | `fixed rule 44 built with -Werror` | PASS |
| Recall, lab scan | `recall-guard.txt`, `nmap-ack-scan` | 97 → 97 | PASS |
| Recall, crafted scans | `recall-guard.txt`, six variants | five keep 97; `ack-scan-primed-silent` 97 → 0 | PARTIAL |
| False positives | `recall-guard.txt`, four benign traces | three at 0; `https-midstream-oneway` 317 → 37 | PARTIAL |
| Other scan types stay silent | `recall-guard.txt`, SYN, FIN, Maimon, NULL, XMAS (`--silent`) | `NOTE silent`, 0 → 0 on each | PASS |
| Memory errors | `recall-guard.txt` | `PASS valgrind 16 run(s) clean`, one run per trace | PASS |
| Guard verdict | `recall-guard.txt` | `VERDICT PARTIAL (RECALL_LOSS, FP_REMAINS, KNOWN_EVASION)` | PARTIAL |
| Regression, other rules | `regression-diff.txt` | 36 checks in both snapshots; no alert line of any other rule changed | PASS |
| Regression, rule 44 | `regression-diff.txt` | `29.http_0.9` (benign) 2 → 0; `VERDICT COMPLETE` | PASS |

Status is the worst of the two verdicts: PARTIAL.

## Results per trace

Alerts of rule 44, original rule → fixed rule (`recall-guard.txt`).

| Trace label | Kind | Before | After |
|---|---|---|---|
| `nmap-ack-scan` | attack, lab capture | 97 | 97 |
| `ack-scan-sport443` | attack, CRAFTED | 97 | 97 |
| `ack-scan-silent` | attack, CRAFTED | 97 | 97 |
| `ack-scan-sport443-silent` | attack, CRAFTED | 97 | 97 |
| `ack-scan-payload` | attack, CRAFTED | 97 | 97 |
| `ack-scan-primed` | attack, CRAFTED | 97 | 97 |
| `ack-scan-primed-silent` | attack, CRAFTED | 97 | **0** |
| `keepalive-http` | benign, lab capture | 10 | 0 |
| `keepalive-no-handshake` | benign, EDITED | 10 | 0 |
| `https-midstream` | benign, CRAFTED | 317 | 0 |
| `https-midstream-oneway` | benign, CRAFTED | 317 | **37** |
| `syn-scan`, `fin-scan`, `maimon-scan`, `null-scan`, `xmas-scan` | other rules' traffic, lab captures | 0 | 0 |

## Regression on the stock checks

Two snapshots of the whole rule set over the 36 stock checks, one with the original rule and one with the fixed rule (`regression-before.txt`, `regression-after.txt`, `regression-diff.txt`).

- Other rules: no alert line changed.
- Rule 44 alerts on one check, `29.http_0.9`, classed benign (`regression-classes.txt`): 2 → 0. The capture holds one client opening 8 HTTP connections to one web server; both alerts name the server's ACKs to its client. They are false positives written into upstream's expected output.
- File an upstream pull request has to update: `check/expect/29.http_0.9.csv`.
- No stock check carries rule 44 as an attack. Recall on the stock set is not tested by upstream; here it rests on the lab and crafted traces.

## Artifacts

- Fixed rule: `rules/44.TCP_ACK_scan.xml` (property id 44, header comment says what changed)
- Original: `rules/44.TCP_ACK_scan.upstream.xml`
- Request: `brief.md`, `feedback.json`
- Audit: `research.md`; traces: `traces.md`
- Saved outputs: `recall-guard.txt`, `candidates.txt`, `regression-before.txt`, `regression-after.txt`, `regression-diff.txt`, `regression-classes.txt`

## Limits and assumptions

- **Known evasion, measured — priming.** A scanner that sends one payload segment (or a SYN) on each port pair before the ACK is not counted when the target does not answer with a RST: `ack-scan-primed-silent` 97 → 0. When the target answers RST the scan is still seen: `ack-scan-primed` 97 → 97.
- **Known evasion, no trace — no expiry.** An ACK scan that reuses the address and port pair of an earlier connection that did not end with a RST is not counted.
- **Remaining false positive, measured.** ACKs seen before any payload of their connection still count: at capture start, or when only one direction is mirrored. `https-midstream-oneway` 317 → 37.
- The other discriminators and their evasions (source port, RST answer, destination-port range, handshake) are listed in `research.md`; none is used alone.
- Unchanged from upstream: only `tcp.flags == 16` is a probe (a PSH/ACK scan is not seen); four ports within 10 ms (a slow scan is not seen); IPv4 only.
- The connection table is fixed-size (65536 slots), shared by all threads, without locks; a colliding connection replaces the older one. Not tested with several engine threads.
- Run time and memory under load were not measured.
- Memory checking is valgrind only; the harness has no ASan path.
- Lab reproduction. The field traffic of issue #48 was not available; the crafted HTTPS traces are synthetic.

## Decision

Ship the fixed rule as PARTIAL. Next steps:

1. Try it on the affected probe. If the capture is one-way, expect residual alerts; a site that can live with the source-port evasion can add option A's condition locally.
2. Upstream pull request: the fixed rule, the update of `check/expect/29.http_0.9.csv`, and a new ACK-scan check, since the stock set has none.
3. To reach COMPLETE: expiry of table entries, and a decision on priming (for example a per-source count of first-seen port pairs instead of ACK-only packets).
