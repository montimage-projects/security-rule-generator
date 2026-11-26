# Research notes — rule 309, TII-SSRC-23 HTTP request flood

Run date 2026-11-25. Test bed: the mmt-security fork at 1f4a603 (1.2.22), the commit the deployment runs, built in an Ubuntu 24.04 container with MMT-DPI 1.10.3 (the probe's DPI version), no network. All alert counts below come from `recall-guard.txt`, `candidates.txt` and `regression-diff.txt`; field counts come from the deployment's Loki, read only. Addresses of the monitored network are replaced: 192.0.2.10 the affected workstation, 192.0.2.11 the second workstation.

## 1. The request

One sentence, relayed by the operator's assistant: review the rules with the most alerts in the last few days (`brief.md`). `validate_feedback.py --from-text` read it as rule 309, type `false_positive`. The review then wrote the richer `feedback.json` (origin `generated`, the Loki counts summarised, one alert as a sample with addresses replaced); it validates with one warning, `MISSING_EVIDENCE evidence.pcaps` (`feedback-validation.txt`).

## 2. The original and its baseline

Origin `generated`: the original is fetched from this repository, `examples/2026-11-19-tii-ssrc-23/mmt-rules/234.http_request_flood.xml`, and renumbered 234 → 309 (property id and the comment's first line), as the deployment did. The deployed copy is identical to it except for two comment lines naming its source; it was compared and not compiled. The test bed defines no rule 309 (`grep property_id="309"` finds nothing), so the regression snapshots add the rule to the stock set (`--add`).

## 3. What the rule does

`rules/309.http_request_flood.upstream.xml`, one `THEN` property, both events on the same packet (`delay_min` = `delay_max` = 0 s):

1. event 1: an IPv4 packet whose HTTP message is a request (`http.method` present) and `ip.src != ip.dst`;
2. event 2: `#em_rate_count(meta.utime, 20)`: a static counter, reset when `tv_sec` changes, true when it reaches 20.

Measured with a counting copy of the function on `own-host-http-15min`: it ran 119 times, once per IPv4 packet carrying an HTTP request (the capture has 121, IPv6 excluded), and its count follows the wall-clock second. So the rule alerts on the 20th HTTP request packet of any second, from any host to any host, at most once per second, and the alert names that 20th packet's addresses.

| # | Assumption in the rule | Why it is wrong |
|---|---|---|
| a | 20 HTTP requests in one second is a flood. | Only toward one server. The counter is global: a workstation's clients add up across every server they talk to. |
| b | The packet that completes the count belongs to the flood. | The alert names whichever request came 20th: a mirror, a relay server, a CDN. |
| c | A request is a packet. | MMT-DPI reports the first HTTP request of a packet; a client that pipelines sends many requests per packet. That undercounts (§ 8) but is not the false positive. |

## 4. Field evidence (rung 1, read from Loki)

Read only, `{kind="alert", origin="live"} | rule_id="309"` over the 3 days before 2026-11-25 17:00Z, and the probe's own session reports (`{report="session"}`) for the alerting address pairs: they carry the far end's name (`peer_name`, from DNS or the HTTP Host) and MMT-DPI's application.

- **Since the fork engine went live (2026-11-24 21:43Z): 20 alerts.** 17 on the second workstation name Ubuntu mirrors on port 80: `archive.ubuntu.com` and `security.ubuntu.com` reached through a CDN (12 + 3) and through Canonical's own addresses (1 + 1). 3 on the affected workstation name two Tailscale relay (DERP) servers; the same addresses carry the daemons' STUN traffic on UDP 3478 and HTTP on port 80.
- **Over 3 days: 192 alerts**, 168 on the affected workstation and 24 on the second. Before the fork engine, the affected workstation's 165 named Ubuntu mirrors through the CDN (71 + 58; `ports.ubuntu.com` in its session reports), a French university mirror (9), Canonical's own address (1) and Tailscale relay servers (26); the second workstation's 7 named the CDN mirror.
- Every alert is HIGH and outbound: the workstation is the client. The busiest hours (44 alerts at 12:00 UTC on 2026-11-23, 31 at 09:00 and 27 at 11:00 on 2026-11-24) name package mirrors.

What software sends the requests, read from the captures (§ 5): apt (`Debian APT-HTTP/1.3`), which uses plain HTTP to the Ubuntu mirrors and pipelines its requests, and the Tailscale daemon (`Go-http-client/1.1`, `GET /generate_204?t=<unix time>` to relay servers by address), its captive-portal check, which runs on its own when the network changes or the daemon checks connectivity. The affected workstation runs two Tailscale daemons.

## 5. What the traffic is (field captures)

Two captures of the affected workstation's TCP port 80 (`traces.md`), 15 and 10 minutes, with ordinary apt runs started in throwaway containers.

| Sender | What it sends | Request packets per second (busiest) |
|---|---|---|
| Tailscale captive-portal check | 5 relay servers, one connection per request, 3 per server per second, for 5 s | 15 in all, 3 per server |
| `apt-get update` (24.04, 22.04) | index files from the ports mirror, pipelined | 11-12 to one server |
| apt package download (70 and 159 packages, 85 and 161 MB) | 1-3 connections to 1-3 mirror addresses, pipelined: up to 48 requests per second in 12 packets | 12 to one server |

No second of either capture reaches 20 request packets, so the original stays silent on both (0 → 0). Each sender alone stays under 20; the field alerts need two of them in the same second: both Tailscale daemons checking at once (30), a check during an apt run (27), or two apt runs (24).

## 6. Reproduction (BEFORE)

| Trace | Kind | Original |
|---|---|---|
| `tailscale-captive-check` (the check alone, as captured) | benign | 0 |
| `tailscale-captive-check-x2`, `apt-and-captive-check`, `apt-two-runs` (EDITED: the captures' own packets, overlapped) | benign | 5, 1, 1 |
| `own-host-http-15min`, `own-host-http-apt-10min` (field captures) | benign | 0, 0 |
| `page-load` (lab, a browser-like page load: 41 requests to one server in one second) | benign | 1 |
| `stock-44.45.56-http-parallel` (stock check: 80 requests to one server in one second) | benign | 1 |
| every flood (lab), `stock-15-nikto` | attack | 4 to 10 |
| `http-flood-pipelined` | evasion | 0 |
| SYN, DICOM association and ICMP redirect floods | silent | 0 each |

The complaint is reproduced on the workstation's own packets with edited timing (rung 4): each overlap gives one alert per second in which the summed requests reach 20.

## 7. Root cause

Class `logic / missing state`, the same as rule 313 of the same example (`examples/2026-11-25-review-rule313-fin-scan-fp`): one global counter, no key. It counts every host's requests to every server together and reports the 20th. A flood is many requests toward one server; the counter cannot see "one server".

Not `threshold`: in the field the busiest server got 12-14 request packets in a second, under the limit; the alerts came from the sum. Raising the limit to 50 (candidate E) also loses the distributed flood (40 per second) and the Nikto check (36 per second). Not `direction / initiator`: the workstations really do send the requests.

## 8. Discriminators, and how each is evaded

| Discriminator | What it does | Evasion or cost |
|---|---|---|
| Count per target (destination address) | One server's request rate, whoever sends it: a single-source flood and a botnet flood both count. | A flood spread over several addresses of one service (a load balancer's pool, DNS round robin) counts per address. A busy server's legitimate load counts, as in the original. |
| Count per (source, target) pair | Also removes the field cases. | A distributed flood whose sources each stay under 20 per second is lost (`http-flood-distributed` 10 → 0): the Mirai case of the rule's own dataset. |
| Count per source | — | Keeps the field cases (one workstation's clients add up) and loses the distributed flood. |
| Skip Tailscale's captive-portal URI (`/generate_204`) | Removes the VPN daemons' share only. | Keeps the global counter: two apt runs (`apt-two-runs` 1 → 1) or any two clients still add up. Anyone can flood that URI. |
| Raise the limit (50 per second) | Removes the page-load case too. | Loses the distributed flood and Nikto (10 → 0, 5 → 0); a threshold move with no field number behind it. |
| Count requests, not packets | Would catch pipelined floods. | MMT-DPI reports the first request of a packet (`http-flood-pipelined`: 1,600 requests in 160 packets). A DPI attribute gap, not this complaint. |

## 9. Candidates measured

Five candidates, same 16 traces (`candidates.txt`). Each keeps the 1 s buckets, the limit 20 (except E) and one alert per key and second.

| Candidate | Field-shaped benign traces still alerting (of 3) | Other benign traces still alerting (of 2) | Attack traces lost (of 4) |
|---|---|---|---|
| A — per pair | 0 | 2 | 1 (distributed) |
| **B — per target (chosen)** | **0** | **2** | **0** |
| C — per source | 2 | 2 | 1 (distributed) |
| D — global, captive check skipped | 1 (`apt-two-runs`) | 2 | 0 |
| E — per target, limit 50 | 0 | 1 | 2 (distributed, Nikto) |

Choice: **B**. It is the only candidate that removes every reproduced field false positive and keeps every attack trace at the original's count. The two benign traces it keeps (`page-load` 1 → 1, `stock-44.45.56-http-parallel` 1 → 1) are 41 and 80 requests to one server in one second: at the rule's own limit they are a flood's rate, and the original alerts on them too.

## 10. Notes on the chosen rule

- Event 1 calls `#em309_flood(meta.packet_index, meta.utime, ip.src, ip.dst, tcp.src_port, tcp.dest_port)` with `http.method` in the same expression, so the engine evaluates it only on packets that carry an HTTP request. The function counts the packet against its destination's slot and returns 1 on the 20th in the current second; the verdict is cached against the packet index, timestamp, addresses and ports. Event 2 is the same packet.
- Table: 4,096 target slots (16 bytes each), direct-mapped through a MurmurHash3 finaliser; a colliding target replaces the older one (a hash collision can only restart a count). No lock: the table is shared by all engine threads; a race can lose or add one count.
- The window is the wall-clock second (`tv_sec`), as the original's: a flood of 20-39 requests per second split across a second boundary can stay under 20 in both halves, as before.
- The alert now names the 20th request to the flooded server, so its addresses are a client of that server and the server.
- IPv4 only, like the original (`ip.dst` is read as 4 bytes).
- Compiles with `-Werror`; valgrind clean on all 16 traces (`recall-guard.txt`).

## 11. Stock checks

`regression_snapshot.sh --add` before and after, 97 checks, the fork's 94 rules plus rule 309. `regression_diff.py`: no alert line of any other rule changed. Rule 309 alerts on 2 checks before and after.

| Check | Class | Before | After | Justification |
|---|---|---|---|---|
| `15.nikto` | attack | 5 | 5 | The Nikto web scanner, up to 36 request packets per second to one server: the request rate a flood rule exists to report. The alerts now name the scanner and its target, as before (one target). |
| `44.45.56.http_parallel_benign` | benign | 1 | 1 | One client fetching from one server over 16 parallel connections, 80 requests in one second. A false positive at this limit, in both versions. |

Rule 309 is not part of the test bed, so no `check/expect` file names it: the `EXPECT` lines of `regression-diff.txt` list the checks where it fires today, for the day the rule is proposed upstream.

## 12. Sibling rules from the same example

Read, not replayed. Rule 313's review (same example) found the same global counter in 310, 322 and 324. Rule 308 (example rule 233, TCP SYN flood) uses the same `em_rate_count` design: one global per-second counter of SYNs, alerting on the 40th (read from the example). Any hosts' connection bursts add up the same way, and the alert names whichever SYN came 40th. It is worth the same per-target fix.
