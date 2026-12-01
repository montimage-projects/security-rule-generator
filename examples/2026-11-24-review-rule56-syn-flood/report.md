# Rule 56 — Probable SYN flooding attack: PARTIAL

Rule 56 is meant to catch a SYN flood: many connection requests that are never completed, sent to exhaust a server. The original rule only counted three server answers to one client within 100 ms and never checked whether the connections were completed, so a browser opening a few connections at once raised it. The fixed rule follows each handshake and alerts when one server address and port holds 50 uncompleted connection requests. In the lab the false alerts drop to 0 on all eight traces without a SYN flood that raised the original rule (for example 12 → 0 and 198 → 0), and the fixed rule now sees floods the original missed: spoofed sources, a silent server, 10 SYNs per second. The result is PARTIAL, not complete: a flood of 5 SYNs per second is not seen, a flood of completed connections is no longer reported (598 → 0), one evasion works on one-way captures, and one crafted benign trace now alerts (0 → 3).

## What was reported

One sentence, no evidence: "review and fix the rule 56, there are so many false positive" (`brief.md`, `feedback.json`). The field context is in issue #48: the rule fires on own-network and tunnel traffic, where many legitimate connections open quickly.

This run is a lab reproduction of that case, not field data. Nothing came with the request, so the review found its own evidence, in this order (`research.md`, `traces.md`):

1. supplied traces: none;
2. stock checks: rule 56 alerts on six of the 36 checks, none of them a SYN flood, 223 alerts in total; no stock check tests the rule on an attack;
3. lab captures: one real SYN flood, and six captures without a SYN flood on which the rule alerts;
4. crafted traces: six benign shapes and nine flood variants, each for one assumption of the rule.

## How the attack works and how the rule detects it (added on 2026-11-27, after the run)

_Added for [#62](https://github.com/montimage-projects/security-rule-generator/issues/62), after the run: written from the rule files and this report, with sources limited to those already recorded in the repository. Each rule file gained a matching `Attack:` / `Signal:` / `Sources:` header comment; no rule logic changed._

### Rule 56 — TCP SYN flood

**Attack.** The attacker sends many TCP SYN segments to one server port, often from spoofed source addresses, and never completes the handshakes. Each SYN makes the server keep a half-open connection while it waits for the final ACK, so the backlog fills and legitimate clients can no longer connect (RFC 4987).

**Signal.** TCP, client to server: SYNs toward one destination address and port whose handshakes stay uncompleted, that is, no client ACK acknowledging the server's SYN/ACK (server sequence plus one) arrives within a grace time of 250 ms; the rule alerts when 50 such attempts are pending, looking back 8 s. Distinctive because normal clients complete their handshakes within a round trip, so even a burst of parallel connections leaves almost nothing uncompleted; the count is per destination, whatever the source addresses, so spoofed floods count.

**Rule logic.** One event: the embedded function `em_syn_flood()` follows every handshake in static tables (8192 attempts, 1024 destinations), ignores retransmitted SYNs, drops an attempt when the server answers RST before any SYN/ACK, and returns 1 on the SYN that brings the destination's count of uncompleted attempts older than the grace time to `MMT_SEC_SYN_FLOOD_LIMIT` (default 50); at most one alert per destination per second, with `ip.dst` and `tcp.dest_port` naming the victim. A second event in the same packet checks `ip.src != ip.dst`. The review rewrote this: the upstream rule matched one SYN then three SYN/ACKs to the same client within 100 ms and never checked ports, completion or RST, so completed parallel connections raised it and spoofed floods did not.

**Look-alikes.** The complaint's traffic, many legitimate connections opened quickly on own-network and tunnel links, completes its handshakes and no longer alerts: parallel keep-alive HTTP 12 to 0, a browser opening six connections 8 to 0, a 180 ms tunnel 198 to 0, a browser burst 28 to 0, and the six stock checks where upstream alerted all went to 0. A busy server whose clients take longer than the grace time to ACK (crafted, 300 connections per second with the ACK after 700 ms) now alerts (0 to 3); a dead server tried by many clients looks like a flood too (only a small case measured, 0 alerts). Raising the limit or grace time removes the slow-path alert at a cost in recall.

**Evasions.** Measured: a slow flood under about 7 SYNs per second stays below the limit (5 per second: 0 alerts); a flood of completed handshakes (a connection flood) is no longer reported (598 to 0); on a one-way capture without the server's packets, a blind ACK after each spoofed SYN completes the attempt and hides the flood (0 alerts; with both directions it is seen). Not tested: IPv6, and a flood shorter than twice the grace time.

**Sources.**
- Attack: https://www.rfc-editor.org/rfc/rfc4987 — RFC 4987: many SYN segments, often with spoofed sources, fill a server's backlog of half-open connections; lists the common mitigations
- Detection: none found — searched: the run's report.md, research.md, README.md and brief.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1498.001 https://attack.mitre.org/techniques/T1498/001/ — Network Denial of Service: Direct Network Flood; T1499.001 https://attack.mitre.org/techniques/T1499/001/ — Endpoint Denial of Service: OS Exhaustion Flood
- CVE: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json


## Root cause

Class: `missing_state` (with a `logic_error`).

The original rule matches one SYN, then three SYN/ACKs from the same server address to the same client address within about 100 ms. It does not compare ports and never looks for the client's ACK or for a RST, although its description says "Half TCP handshake without TCP RST". Three completed handshakes match as well as three half-open ones. The census of the traces confirms it: on every benign trace and stock check where the rule fires, the handshakes are completed (`handshake-census.txt`).

The same gap makes it miss real floods. It needs the SYN/ACKs to return to one client address, so it gives 0 alerts on a flood from spoofed sources, 0 when the server does not answer, and 0 at 10 SYNs per second.

## Fix options

Three candidates, measured on the same 23 traces (`candidates.txt`, `recall-guard.txt`; discussion in `research.md`).

| Option | Benign traces alerting (of 13) | Floods detected (of 10) | Evasion | Decision |
|---|---|---|---|---|
| Original | 8 | 4 | spoofed sources; fewer than three SYNs per 100 ms | — |
| A — raise the count to 7 or 15 SYN/ACKs | 3 (A8), 2 (A16) | 3 (`flood-20-per-s` 198 → 0) | fewer SYNs per 100 ms than the count | rejected |
| B — same ports, and the client's RST must follow | 2 (one new) | 5 | no RST: spoofed sources | rejected |
| C — count uncompleted handshakes per destination | 1 (new) | 7 | completed handshakes; under about 7 SYNs per second; blind ACK on a one-way capture | **chosen** |

A cannot separate a browser burst from a slow flood. B detects the lab tool's RST, not the attack. C is the only option that sees spoofed floods.

## Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Request is a valid report | `validate_feedback.py feedback.json` | `RESULT VALID (4 warning(s))`, all `MISSING_EVIDENCE` | PASS |
| Original rule unchanged | `rules/56.syn_flooding.upstream.xml`, byte-identical to the test bed's file | compiles in the guard | PASS |
| Compile (-Werror) | `recall-guard.txt` | `fixed rule 56 built with -Werror` | PASS |
| Recall, lab flood | `recall-guard.txt`, `synflood` | 598 → 1, expected ≥ 1 (one alert per victim per second); the expected count is below the original's 598 (`ALERTS_REDUCED`) | PARTIAL |
| Recall, floods the original sees | `flood-200-per-s`, `flood-20-per-s` (boundary) | 398 → 2, 198 → 8; both expected counts below the original's (`ALERTS_REDUCED`) | PARTIAL |
| Recall, floods the original misses | `flood-10-per-s`, `flood-spoofed`, `flood-silent-server`, `flood-blind-ack` | 0 → 15, 0 → 1, 0 → 1, 0 → 1 | PASS |
| Recall, slow flood | `flood-5-per-s` | 0 → 0, `EXPECT_NOT_MET` | PARTIAL |
| Recall, one-way blind ACK | `flood-blind-ack-oneway` | 0 → 0, `EXPECT_NOT_MET` | PARTIAL |
| Recall, completed handshakes | `connection-flood` | 598 → 0, `RECALL_LOSS` | PARTIAL |
| False positives, reproduced ones | the eight traces without a SYN flood that alert before | all at 0 | PASS |
| False positives, new | `slow-path-busy` | 0 → 3, `NEW_FALSE_POSITIVE` | PARTIAL |
| Memory errors | `recall-guard.txt` | `PASS valgrind 23 run(s) clean`, one run per trace | PASS |
| Guard verdict | `recall-guard.txt` | `VERDICT PARTIAL (ALERTS_REDUCED, EXPECT_NOT_MET, RECALL_LOSS, NEW_FALSE_POSITIVE, KNOWN_EVASION)` | PARTIAL |
| Regression, other rules | `regression-diff.txt` | 36 checks in both snapshots; no alert line of any other rule changed | PASS |
| Regression, rule 56 | `regression-diff.txt` | six benign checks go to 0; `VERDICT COMPLETE` | PASS |

Status is the worst of the two verdicts: PARTIAL.

## Results per trace

Alerts of rule 56, original rule → fixed rule (`recall-guard.txt`).

| Trace label | Kind | Before | After |
|---|---|---|---|
| `synflood` | attack, lab capture | 598 | 1 |
| `flood-200-per-s` | attack, CRAFTED | 398 | 2 |
| `flood-20-per-s` | attack, boundary, CRAFTED | 198 | 8 |
| `flood-10-per-s` | attack, CRAFTED | 0 | 15 |
| `flood-5-per-s` | attack, CRAFTED | 0 | **0** |
| `flood-spoofed` | attack, CRAFTED | 0 | 1 |
| `flood-silent-server` | attack, CRAFTED | 0 | 1 |
| `flood-blind-ack` | attack, CRAFTED | 0 | 1 |
| `flood-blind-ack-oneway` | attack, CRAFTED | 0 | **0** |
| `connection-flood` | attack (not a SYN flood), CRAFTED | 598 | **0** |
| `parallel-keepalive-http` | benign, lab capture | 12 | 0 |
| `browsing-6-parallel` | benign, lab capture | 8 | 0 |
| `six-http-gets` | benign, lab capture | 4 | 0 |
| `nikto-http-scan` | other rule's traffic, lab capture | 4 | 0 |
| `hydra-ssh` | other rule's traffic, lab capture | 2 | 0 |
| `h2-request-flood` | other rule's traffic, lab capture | 1 | 0 |
| `nmap-syn-scan` | other rule's traffic, lab capture | 0 | 0 |
| `browser-burst` | benign, CRAFTED | 28 | 0 |
| `busy-client` | benign, CRAFTED | 0 | 0 |
| `tunnel-180ms` | benign, CRAFTED | 198 | 0 |
| `dead-server` | benign, CRAFTED | 0 | 0 |
| `refused-port` | benign, CRAFTED | 0 | 0 |
| `slow-path-busy` | benign, CRAFTED | 0 | **3** |

The lower counts on the first three floods are de-duplication: the original raises one alert per SYN, the fixed rule one per victim per second. The alert names the victim in `ip.dst` and `tcp.dest_port`.

## Regression on the stock checks

Two snapshots of the whole rule set over the 36 stock checks, one with the original rule and one with the fixed rule (`regression-before.txt`, `regression-after.txt`, `regression-diff.txt`).

- Other rules: no alert line changed.
- Rule 56 alerts on six checks, all classed benign (`regression-classes.txt`, reasons in `research.md`): `10.http.port` 1 → 0, `15.nikto` 192 → 0, `29.http_0.9` 4 → 0, `30.31.nfs_upload` 1 → 0, `37.WannaCry` 24 → 0, `77.log4shel_ldap_uri_params_ev0_1request` 1 → 0. They are false positives written into upstream's expected output.
- Files an upstream pull request has to update: `check/expect/10.http.port.csv`, `check/expect/15.nikto.csv`, `check/expect/29.http_0.9.csv`, `check/expect/30.31.nfs_upload.csv`, `check/expect/37.WannaCry.csv`, `check/expect/77.log4shel_ldap_uri_params_ev0_1request.csv`. The first and the fourth become empty.
- No stock check carries rule 56 as an attack. Recall rests on the lab flood and the crafted floods.

## Artifacts

- Fixed rule: `rules/56.syn_flooding.xml` (property id 56, header comment says what changed)
- Original: `rules/56.syn_flooding.upstream.xml`
- Request: `brief.md`, `feedback.json`
- Audit: `research.md`; traces: `traces.md`
- Saved outputs: `recall-guard.txt`, `candidates.txt`, `tuning.txt`, `handshake-census.txt`, `regression-before.txt`, `regression-after.txt`, `regression-diff.txt`, `regression-classes.txt`

## Limits and assumptions

- **Known evasion, measured — slow flood.** Under about 7 SYNs per second the count stays below 50: `flood-5-per-s` 0 → 0. The original misses it too. A longer grace time catches it and loses the short floods (`tuning.txt`).
- **Known evasion, measured — completed handshakes.** An attacker who completes each handshake is not counted: `connection-flood` 598 → 0. That is a connection flood, which holds full connections; the original reported it only because it reported any burst of connections.
- **Known evasion, measured — one-way capture.** When the server's packets are not captured, any client ACK completes an attempt, so a blind ACK after each spoofed SYN hides the flood: `flood-blind-ack-oneway` 0 → 0. With both directions the same flood is seen: `flood-blind-ack` 0 → 1.
- **Known gap, no trace — IPv6.** Not covered, as in the original.
- **New false positive, measured.** A busy server whose clients need longer than the grace time: `slow-path-busy` 0 → 3 (300 new connections per second, client ACK after 700 ms). `MMT_SEC_SYN_FLOOD_LIMIT=200` removes it and also stops detecting the 20 and 10 SYNs-per-second floods (`tuning.txt`).
- A dead server that many different clients keep trying looks like a flood without answers; only a small case was measured (`dead-server`, 6 attempts, 0 alerts).
- The rule counts when a new SYN arrives. A flood shorter than twice the grace time can end before it is counted; at the defaults that is 0.5 s, not measured.
- Alerts are fewer by design: at most one per destination per second.
- The two tables are fixed-size (8192 attempts, 1024 destinations), shared by all threads, without locks. Not tested with several engine threads.
- Run time and memory under load were not measured.
- Memory checking is valgrind only; the harness has no ASan path.
- Lab reproduction. The field traffic of issue #48 was not available; the tunnel and long-path traces are synthetic.

## Decision

Ship the fixed rule as PARTIAL. Next steps:

1. Try it on the affected probe with the default settings. If a busy server on a slow path alerts, raise `MMT_SEC_SYN_FLOOD_LIMIT` or `MMT_SEC_SYN_FLOOD_GRACE_MS` for that probe; `tuning.txt` shows what each choice costs.
2. Upstream pull request: the fixed rule, the six `check/expect` files listed above, and a new SYN-flood check, since the stock set has none.
3. To reach COMPLETE: decide whether connection floods belong to this rule or to a new one, and replace the fixed limit by one that follows the server's normal rate of slow handshakes.
