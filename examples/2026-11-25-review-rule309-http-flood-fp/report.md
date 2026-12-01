# Rule 309 — TII-SSRC-23 HTTP request flood: PARTIAL

Rule 309 is meant to catch an HTTP request flood. It fires on ordinary client traffic instead: it counts every packet that carries an HTTP request, from all hosts to all servers together, and alerts on the 20th in any second. A workstation's apt runs and its VPN daemons' connectivity checks each stay under 20 per server, but together they reach 20, and the alert then names whichever mirror or relay server came 20th. The fixed rule counts the requests per target, the server they go to, over all sources, with the same limit of 20 per second. On the reproductions built from the workstation's own packets, the alerts drop to 0 (5 → 0, 1 → 0, 1 → 0). Every flood keeps its alerts: the single-source floods, the 10-source flood and the stock Nikto check (4 traces, same counts). No other rule changes on the 97 stock checks. The result is PARTIAL. A client that sends 20 or more requests to one server in one second still alerts, as before (a browser-like page load 1 → 1, the stock parallel-clients check 1 → 1). A pipelined flood stays invisible, as before (0 → 0). The field captures never reached the threshold, so the field effect is an estimate.

## What was reported

"review for the rules that have lots of alerts in the last few days only" (`brief.md`, `feedback.json`). Rule 309 had 20 alerts since the fork engine went live (2026-11-24 21:43Z), 17 on one workstation and 3 on the other, and 192 over 3 days (`research.md` § 4). Every alert is HIGH and outbound and names a workstation as the flooder of an Ubuntu package mirror (often a CDN address in front of it) or of a Tailscale relay server.

Field evidence, read from the deployment's Loki and its probes' session reports:

- The far ends are Ubuntu archive, security and ports mirrors, a university mirror, and Tailscale relay servers.
- The senders, read from two captures of the workstation's own port-80 traffic, are apt (plain HTTP, pipelined) and the Tailscale daemon's captive-portal check (`GET /generate_204` to 5 relay servers, 15 per second). The workstation runs two Tailscale daemons.

Reproduced on edited traces made of the captures' own packets (rung 4), lab floods and a page load (rung 3), and the stock checks (rung 2). In the field captures, no second reaches 20 request packets (at most 15 in all, 12 to one server), so the original stays silent on them (0 → 0).

## How the attack works and how the rule detects it (added on 2026-11-27, after the run)

_Added for [#62](https://github.com/montimage-projects/security-rule-generator/issues/62), after the run: written from the rule files and this report, with sources limited to those already recorded in the repository. Each rule file gained a matching `Attack:` / `Signal:` / `Sources:` header comment; no rule logic changed._

### Rule 309 — HTTP request flood

**Attack.** One or many attacking hosts (a DoS tool such as GoldenEye, or Mirai bots) send HTTP requests to one web server as fast as they can. Each request is legitimate-looking, but their volume uses up the server's connections, worker threads or application resources until real users are no longer served (CAPEC-488, ATT&CK T1499.002).

**Signal.** HTTP over IPv4, client to server: 20 packets carrying an HTTP request (`http.method` present) toward the same destination address within one wall-clock second, summed over every source. Distinctive because a flood concentrates requests on one target; ordinary clients spread their requests over several servers, and in the field the busiest server got 12 to 14 request packets in a second.

**Rule logic.** Event 1 calls the embedded function `em309_flood(meta.packet_index, meta.utime, ip.src, ip.dst, tcp.src_port, tcp.dest_port)` on each packet with an HTTP request and `ip.src != ip.dst`; the function keeps a direct-mapped table of 4096 targets with a count per wall-clock second and returns 1 on the 20th request to that target in the second, at most once per target and second. Event 2 is the same packet. The review changed the key: the original kept one global counter for all hosts and all servers, so a workstation's clients added up across servers and the alert named whichever server came 20th.

**Look-alikes.** The complaint's traffic, a workstation's apt runs to Ubuntu mirrors and Tailscale captive-portal checks (`GET /generate_204` to five relay servers), no longer alerts on the reproductions built from its own packets (5 to 0, 1 to 0, 1 to 0). One client sending 20 or more requests to one server in a second still alerts, as before: a browser-like page load (41 requests, 1 to 1) and the stock parallel-clients check (80 requests, 1 to 1). A busy web server's legitimate load would alert too (not tested on a server).

**Evasions.** Measured: a pipelined flood that packs several requests per segment is counted once per packet, since MMT-DPI reports the first request of a segment (160 requests per second in 16 packets: 0 alerts, before and after). Not tested: a flood slower than 20 request packets per second per target address, one spread over several addresses of one service (a load balancer pool, round-robin DNS), HTTPS and HTTP/2 floods, and IPv6.

**Sources.**
- Attack: https://capec.mitre.org/data/definitions/488.html — CAPEC-488 HTTP Flood: legitimate-looking HTTP requests in volumes large enough to consume a server's application-layer resources
- Attack: https://attack.mitre.org/techniques/T1499/002/ — ATT&CK sub-technique that names the simple HTTP flood against one web server
- Detection: none found — searched: the run's report.md, research.md, README.md and brief.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1499.002 https://attack.mitre.org/techniques/T1499/002/ — Endpoint Denial of Service: Service Exhaustion Flood
- CVE: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json


## Root cause

Class: `logic / missing state`, the same as rule 313 of the same example (`examples/2026-11-25-review-rule313-fin-scan-fp`).

- One global counter, no key. The original adds every IPv4 packet that carries an HTTP request, whoever sends it and wherever it goes, to one static counter. The counter resets when the wall-clock second changes, and the rule alerts on the 20th.
- A flood is many requests toward one server. The counter instead sums one workstation's clients across all their servers.
  - Two Tailscale daemons checking in the same second: 32 request packets, at most 7 per relay server.
  - A check during an apt run: 27 in all, 12 to one mirror.
  - Two apt runs at once: 24 in all, 14 to one mirror.
- The alert names the 20th packet, so it blames a mirror or relay server that received a dozen requests.
- Not a threshold problem: in the field the busiest server got 12-14 request packets in a second, under the limit. The alerts came from the sum.

## Fix options

Five candidates were measured on the same 16 traces (`candidates.txt`, discussion in `research.md` § 8-9). Each keeps the 1 s buckets and one alert per key and second.

| Option | Field-shaped benign traces still alerting (of 3) | Attack traces lost (of 4) | Decision |
|---|---|---|---|
| A — per (source, target) pair | 0 | 1 (`http-flood-distributed`) | rejected: misses a flood whose sources each stay under 20 |
| **B — per target** | **0** | **0** | **chosen** |
| C — per source | 2 | 1 | rejected: one workstation's clients still add up |
| D — global counter, Tailscale's `/generate_204` not counted | 1 (`apt-two-runs`) | 0 | rejected: keeps the global sum, anyone can flood that URI |
| E — per target, limit 50 | 0 | 2 (distributed flood, Nikto) | rejected: a threshold move that loses floods, no field number behind it |

B is the only option that removes every reproduced field false positive without losing an attack trace. The 2 benign traces it keeps are also kept by A, C and D. E removes one of them, `page-load`, but loses 2 attack traces.

## Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Request is a valid report | `validate_feedback.py feedback.json --original` | `RESULT VALID (1 warning(s))`, `MISSING_EVIDENCE evidence.pcaps` | PASS |
| Original rule unchanged | `rules/309.http_request_flood.upstream.xml`: the example's rule 234 renumbered 309 | identical to the deployed copy except its two comment lines naming the source; compiles in the guard | PASS |
| Compile (-Werror) | `recall-guard.txt` | `fixed rule 309 built with -Werror` | PASS |
| Recall, lab floods and stock Nikto | `recall-guard.txt`, 4 attack traces | 4 → 4, 10 → 10, 10 → 10, 5 → 5 | PASS |
| Known evasion, pipelined flood | `http-flood-pipelined` | 0 → 0, declared (both versions blind) | PARTIAL |
| False positives, the complaint | 3 field-shaped benign traces | 5 → 0, 1 → 0, 1 → 0 | PASS |
| False positives, field captures and the check alone | 3 benign traces | 0 → 0 each | PASS |
| False positives, one client to one server | `page-load`, `stock-44.45.56-http-parallel` | 1 → 1, 1 → 1 | PARTIAL |
| Other floods stay silent | SYN, DICOM association, ICMP redirect floods (`--silent`) | 0 → 0 on all 3 | PASS |
| Memory errors | `recall-guard.txt` | `PASS valgrind  16 run(s) clean` | PASS |
| Guard verdict | `recall-guard.txt` | `VERDICT PARTIAL (FP_REMAINS, KNOWN_EVASION)` | PARTIAL |
| Regression, other rules | `regression-diff.txt` | 97 checks in both snapshots; no alert line of any other rule changed | PASS |
| Regression, rule 309 | `regression-diff.txt` | `15.nikto` (attack) 5 → 5, `44.45.56.http_parallel_benign` (benign) 1 → 1; `VERDICT COMPLETE` | PASS |

Status is the worst of the two verdicts: PARTIAL. No attack trace lost an alert.

## Results per trace

Alerts of rule 309, original → fixed (`recall-guard.txt`).

| Trace label | Kind | Before | After |
|---|---|---|---|
| `http-flood` | attack, lab | 4 | 4 |
| `http-flood-60rps` | attack, lab | 10 | 10 |
| `http-flood-distributed` | attack, lab | 10 | 10 |
| `stock-15-nikto` | attack, stock check | 5 | 5 |
| `http-flood-pipelined` | evasion, lab | 0 | 0 |
| `tailscale-captive-check` | benign, field (the check's flows) | 0 | 0 |
| `tailscale-captive-check-x2` | benign, EDITED from the field capture | 5 | 0 |
| `apt-and-captive-check` | benign, EDITED from the field capture | 1 | 0 |
| `apt-two-runs` | benign, EDITED from both field captures | 1 | 0 |
| `own-host-http-15min` | benign, field capture | 0 | 0 |
| `own-host-http-apt-10min` | benign, field capture | 0 | 0 |
| `page-load` | benign, lab | 1 | **1** |
| `stock-44.45.56-http-parallel` | benign, stock check | 1 | **1** |
| `stock-56.57-syn-flood`, `stock-220-dicom-association-flood`, `stock-20-icmp-redirect-flood` | other floods | 0 | 0 |

## Regression on the stock checks

Two snapshots of the fork's 94 rules plus rule 309 over the 97 stock checks, one with the original and one with the fixed rule (`regression-before.txt`, `regression-after.txt`, `regression-diff.txt`, classes in `regression-classes.txt`).

- Other rules: no alert line changed.
- Rule 309 alerts on 2 checks before and after:
  - `15.nikto` is classed attack: the Nikto scanner sends up to 36 request packets per second to one server, the rate a flood rule reports. 5 → 5.
  - `44.45.56.http_parallel_benign` is classed benign: one client sends 80 requests over 16 connections to one server in one second. 1 → 1, a false positive in both versions.
  - The alerts' content changed: the fixed rule's event 1 also lists `meta.utime` and `meta.packet_index`, and its event 2 lists `ip.src` and `ip.dst` instead of `meta.utime`.
- `EXPECT` lines: `check/expect/15.nikto.csv` and `check/expect/44.45.56.http_parallel_benign.csv`. Rule 309 is not in the test bed, so neither file names it today. An upstream pull request that adds the rule needs those lines.

## Field effect (estimate, not a replay)

The fix would have removed all 20 rule-309 alerts logged since the fork engine went live, and most, likely all, of the 192 over 3 days. This is an estimate from the alerts' content and the two captures; no capture of the alerting seconds exists. The basis:

- The 3 alerts on the affected workstation name Tailscale relay servers. A captive-portal check sends 3 requests per relay server per second, and two daemons checking at once send 7. That is far from 20 to one server.
- The 17 alerts on the second workstation name Ubuntu mirrors. On the affected workstation, apt sent at most 12-14 request packets per second to one mirror address (3 measured runs, 85 to 161 MB, apt 2.4 and 2.8), because it pipelines. The second workstation was not captured: its apt version and mirror (a CDN address) differ, so its 17 are the least certain part of the estimate.
- No alert of the 3 days names a server that is not a package mirror or a Tailscale relay server.

## Artifacts

- Fixed rule: `rules/309.http_request_flood.xml` (property id 309, header comment says what changed)
- Original: `rules/309.http_request_flood.upstream.xml` (the example's rule 234 renumbered 309), superseded
- Request: `brief.md`, `feedback.json`, `feedback-validation.txt`, `questions.md`
- Audit: `research.md`; traces: `traces.md`, `session-shape.txt`
- Saved outputs: `recall-guard.txt`, `candidates.txt`, `regression-before.txt`, `regression-after.txt`, `regression-diff.txt`, `regression-classes.txt`; post-review hardening check: `post-review-hardening.txt`

## Limits and assumptions

- **Remaining false positive, measured: one client, one server, 20 or more requests in one second.** Examples are a browser-like page load (`page-load`, 41 requests, 1 → 1) and the stock parallel-clients check (80 requests, 1 → 1). The original alerts on both too. At this limit they look like a flood; telling them apart needs a longer window or response timing, not a key.
- **A busy server's legitimate load** (20 or more requests per second from all its clients) alerts, as before. The two monitored hosts are workstations; a monitored web server would need its own limit.
- **Known evasion, measured: pipelining.** A flood that packs several requests per segment is counted once per segment, as before (`http-flood-pipelined`: 160 requests per second in 16 packets, 0 → 0). MMT-DPI reports the first request of a packet: counting every request needs an MMT-DPI attribute that does not exist.
- **Known evasion, no trace:**
  - a flood slower than 20 request packets per second per target address, or one spread over several addresses of one service (a load balancer's pool, round-robin DNS);
  - HTTPS and HTTP/2 floods (no request visible), as before.
- **Field effect not replayed.** The field captures did not reach the threshold, and the review did not start a second Tailscale daemon's check or touch Tailscale. The reproductions are the captures' own packets, overlapped in time.
- **Dataset not replayed.** The TII-SSRC-23 captures (`http_dos`, one source; `mirai_ddos_http`, several bots, one target) are not on the review host. Their example alerts name one target per flood, which a per-target count keeps, but this is unproven here.
- The verdict cache key was hardened during PR review to the packet index, timestamp, addresses and ports, and same-address packets are not counted. The original field/lab outputs predate this hardening; `post-review-hardening.txt` reran compilation with `-Werror`, valgrind and all 99 current stock checks after it. The hardened rule compiled cleanly, valgrind stayed clean, attack recall on the stock Nikto check stayed 5 → 5, the known benign parallel HTTP case stayed 1 → 1, no other rule changed, and the stock regression verdict stayed COMPLETE.
- The target table is fixed-size (4,096 slots) and direct-mapped, shared by all engine threads without locks. Not tested with several engine threads.
- The window is the wall-clock second, as in the original.
- IPv4 only, as in the original.
- Run time and memory under load were not measured. The function runs on every packet that carries an HTTP request.
- Memory checking is valgrind only.
- The lab traces use nginx 1.27.5 and a Python 3.12 client on a Docker network. The edited traces are synthetic in their timing.

## Decision

Ship the fixed rule as PARTIAL. Next steps:

1. Replace the vendored rule 309 in the deployment with `rules/309.http_request_flood.xml` and watch its count. The expected count on both workstations is 0 a day during package updates and VPN checks.
2. Apply the same per-target count to rule 308 (the example's TCP SYN flood, the same global per-second counter; `research.md` § 12). Rules 310, 322 and 324 need the same fix (rule 313's review).
3. To reach COMPLETE, settle the one-client-one-server case (for example, a limit per target over several seconds) and replay the TII-SSRC-23 flood captures.
