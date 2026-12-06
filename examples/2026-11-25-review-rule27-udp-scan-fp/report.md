# Rule 27 — UDP scan: PARTIAL

Rule 27 is meant to catch a UDP port scan: one source sending to 4 different ports of one target, each within 10 ms. In the field it fires on a peer-to-peer VPN instead. Tailscale pings every candidate address and port of a peer at once, from its one UDP socket, and a peer site behind NAT exposes many ports on one public address. One path-discovery round is then the shape of a UDP scan. A few alerts name LAN discovery broadcasts to 255.255.255.255. The fixed rule keeps the chain and adds one condition to each step: a datagram counts as a probe only when it is sent to one host (not broadcast, not multicast) and its payload does not start with the 6-byte Tailscale disco magic. On the reproductions built from the workstation's own disco pings, the alerts drop to 0 (3 → 0, 13 → 0, 3 → 0); the broadcast case drops too (1 → 0). Every UDP scan keeps all its alerts (7 attack traces, same counts), and no other rule changes on the 97 stock checks. The result is PARTIAL: two declared evasions (1 → 0 each: a scan whose payload starts with the magic, a scan sent to the broadcast address), the UDP traceroute false positive the triage flagged is not addressed (13 → 13), and the field capture never reached the threshold, so the field effect is an estimate.

## What was reported

"review for the rules that have lots of alerts in the last few days only" (`brief.md`, `feedback.json`). Rule 27 had the most: 728 alerts since the fork engine went live (2026-11-24 21:43Z), 651 on the affected workstation and 77 on a second one, and 1,583 over 3 days (`research.md` § 4). The deployment ignores rule 27 for its verdict, but it floods the dashboards and the noisy-rule notices.

Field evidence, read from the deployment's Loki: since the fork engine, every alert is one of two kinds.

- 709 name a workstation itself as the scanner of the public address of a Tailscale peer. On the affected workstation, 451 come from the system daemon's port 41641 and 181 from a second, userspace daemon with a random port. On the second workstation, 77 come from its daemon's port 41641.
- 19 name a LAN host sending discovery broadcasts to 255.255.255.255 on several ports.

Reproduced on edited traces made of the workstation's own disco pings (rung 4), crafted broadcasts (rung 4), lab UDP scans and a traceroute (rung 3), and the stock checks (rung 2). A 15-minute capture of the workstation's own UDP traffic holds the same disco pings (16 distinct ports of one peer) but in rounds of at most 3 ports within 10 ms, so the original stays silent on it (0 → 0).

## How the attack works and how the rule detects it (added on 2026-12-06, after the run)

_Added for [#62](https://github.com/montimage-projects/security-rule-generator/issues/62) when rebasing onto `main`, after the run: written from the rule file and this report, with sources limited to those already recorded in the repository. The rule file gained a matching `Attack:` / `Signal:` / `Sources:` / `References:` header comment; no rule logic changed._

### Rule 27 — UDP port scan

**Attack.** The scanner sends one UDP datagram to each of many ports of one target (nmap `-sU`). A closed port answers with ICMP port unreachable; an open port answers with protocol data or stays silent. The scanner learns which UDP services the target runs.

**Signal.** UDP, from the host that opened the session (`ip.src == ip.client_addr`): 4 distinct destination ports of one target in a row, each within 10 ms of the previous. A datagram counts only when it goes to a single host (not 255.255.255.255, not 224.0.0.0/4) and its payload does not start with the 6-byte Tailscale disco magic `54 53 F0 9F 92 AC`. Distinctive because a scan probes one host's ports with ordinary payloads, while Tailscale path discovery always carries the disco magic and LAN discovery is broadcast.

**Rule logic.** The original THEN chain of 4 events is unchanged. Each event adds the embedded function `em27_probe(udp.p_data, ip.dst)`, which returns 1 only for a datagram to a unicast IPv4 target whose UDP data does not start with the disco magic. It reads `udp.p_data` rather than `ip.p_payload` or `udp.p_payload` for the reasons in _Fix options_.

**Look-alikes.** Tailscale disco rounds from the workstation's own pings (3 → 0, 13 → 0, 3 → 0) and LAN discovery broadcasts (1 → 0) no longer alert. A UDP traceroute still alerts (13 → 13, not addressed).

**Evasions.** Measured: a scan whose every payload starts with the disco magic (1 → 0) and a scan sent to the broadcast address (1 → 0). Not tested: IPv6 (the rule is IPv4 only, as before), and a scan slower than 4 ports within 10 ms per step (as in the original).

**Sources.**
- Attack: https://nmap.org/book/scan-methods-udp-scan.html — describes the UDP scan: one datagram per port, ICMP port unreachable for closed ports, protocol payloads for known ports
- Look-alike: https://tailscale.com/blog/how-nat-traversal-works — why a peer-to-peer VPN probes every candidate address and port of a peer at once
- Detection: none found — searched: the run's report.md, research.md, README.md and brief.md, landing-page/data/attack-references.json

**References.** Added on 2026-12-06, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CVE: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json

## Root cause

Class: `logic / missing state`.

- The rule counts the right fields but cannot tell path discovery from a scan: both are one source, one target address, many destination ports, within milliseconds. A round over N candidate ports gives N − 3 alerts.
- It is not a threshold problem. One round reaches 16 distinct ports in 4.5 ms; lab nmap scans reach 20-24 per 10 ms chain and the stock 27.udp_scan check 5 (`session-shape.txt`). No count separates them.
- It is not an initiator problem. The VPN daemon really opens those sessions. The fork's `ip.src == ip.client_addr` condition is right: it already removed the 652 pre-fork alerts on the LAN gateway's DNS replies.
- What separates them is in the datagram. Every Tailscale disco message starts with the same 6 bytes, `54 53 F0 9F 92 AC` ("TS" and U+1F4AC). A broadcast reaches every host of the segment, not one host's ports.

## Fix options

Five candidates were measured on the same 21 traces (`candidates.txt`, discussion in `research.md` § 8-9). All keep the original chain.

| Option | Field-shaped benign traces still alerting (of 4) | Attack traces lost (of 7) | Evasion traces still seen (of 2) | Decision |
|---|---|---|---|---|
| A — no disco message | 1 | 0 | 1 | rejected: keeps the broadcast case |
| B — no broadcast/multicast target | 3 | 0 | 1 | rejected: keeps every Tailscale case |
| **C — A + B** | **0** | **0** | **0** | **chosen** |
| D — not from port 41641 | 2 | 1 (`-g 41641` scan) | 2 | rejected: loses a real scan, misses the userspace daemon |
| E — C + no WireGuard-shaped datagram | 0 | 0 | 0 | rejected: same counts as C, larger evasion surface |
| raise the port count | — | — | — | rejected from the session shapes: no count separates 16 from 5 |

A first version of C read `ip.p_payload`. It gave the same counts, but its regression diff failed: copying every packet's IP payload into the engine's messages crowded out the reassembled TCP streams of rules 97, 200, 208 and 216 (rule 97 50 → 0 alerts on one HTTP/2 check). The chosen rule reads `udp.p_data`, copied for UDP only. `udp.p_payload` was not used: an event that reads it is never evaluated on an empty datagram without Ethernet padding (`research.md` § 10).

## Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Request is a valid report | `validate_feedback.py feedback.json --original` | `RESULT VALID (1 warning(s))`, `MISSING_EVIDENCE evidence.pcaps` | PASS |
| Original rule unchanged | `rules/27.udp_scan.upstream.xml`: the fork's file at 1f4a603 | identical to the test bed's file; the deployed `.so` embeds its sha256; compiles in the guard | PASS |
| Compile (-Werror) | `recall-guard.txt` | `fixed rule 27 built with -Werror` | PASS |
| Recall, lab, crafted and stock scans | `recall-guard.txt`, 7 attack traces | every count unchanged (99, 38, 96, 82, 3, 4, 83) | PASS |
| Known evasions | `nmap-udp-scan-disco-prefix`, `udp-scan-broadcast` | 101 → 0, 97 → 0, declared | PARTIAL |
| False positives, the complaint | 4 field-shaped benign traces | 3 → 0, 13 → 0, 3 → 0, 1 → 0 | PASS |
| False positives, other | `udp-traceroute`; field capture and DNS burst | 13 → 13 (not this complaint); 0 → 0, 0 → 0 | PARTIAL |
| Other traffic stays silent | TCP SYN, NULL, ACK scans, IP protocol scan, UDP fragments (`--silent`) | 0 → 0 on all 5 | PASS |
| Memory errors | `recall-guard.txt` | `PASS valgrind  21 run(s) clean` | PASS |
| Guard verdict | `recall-guard.txt` | `VERDICT PARTIAL (RECALL_LOSS, FP_REMAINS, KNOWN_EVASION)` | PARTIAL |
| Regression, other rules | `regression-diff.txt` | 97 checks in both snapshots; no alert line of any other rule changed | PASS |
| Regression, rule 27 | `regression-diff.txt` | `27.udp_scan` 4 → 4, `27.nmap_udp_scan` 83 → 83 (attack); `VERDICT COMPLETE` | PASS |

Status is the worst of the two verdicts: PARTIAL. `RECALL_LOSS` is raised only by the two evasion traces; no attack trace lost an alert. `FP_REMAINS` is raised only by `udp-traceroute`.

## Results per trace

Alerts of rule 27, original → fixed (`recall-guard.txt`).

| Trace label | Kind | Before | After |
|---|---|---|---|
| `nmap-udp-scan` | attack, lab | 99 | 99 |
| `nmap-udp-scan-t3` | attack, lab | 38 | 38 |
| `nmap-udp-scan-sport41641` | attack, lab | 96 | 96 |
| `nmap-udp-scan-highports` | attack, lab | 82 | 82 |
| `udp-scan-unpadded` | attack, CRAFTED | 3 | 3 |
| `stock-27-udp-scan` | attack, stock check | 4 | 4 |
| `stock-27-nmap-udp-scan` | attack, stock check | 83 | 83 |
| `nmap-udp-scan-disco-prefix` | evasion, lab | 101 | **0** |
| `udp-scan-broadcast` | evasion, CRAFTED | 97 | **0** |
| `tailscale-disco-burst-6` | benign, EDITED from the field capture | 3 | 0 |
| `tailscale-disco-burst-16` | benign, EDITED from the field capture | 13 | 0 |
| `tailscale-userspace-burst` | benign, EDITED from the field capture | 3 | 0 |
| `broadcast-discovery` | benign, CRAFTED | 1 | 0 |
| `own-host-udp-15min` | benign, field capture | 0 | 0 |
| `udp-traceroute` | benign, lab | 13 | **13** |
| `stock-27-dns-burst` | benign, stock check | 0 | 0 |
| `nmap-tcp-syn-scan`, `stock-26-protocol-scan`, `stock-42-null`, `stock-44-ack`, `stock-53-frag-udp` | other traffic | 0 | 0 |

## Regression on the stock checks

Two snapshots of the fork's 94 rules over the 97 stock checks, one with the original rule 27 and one with the fixed rule (`regression-before.txt`, `regression-after.txt`, `regression-diff.txt`, classes in `regression-classes.txt`).

- Other rules: no alert line changed.
- Rule 27 alerts on 2 checks, both UDP scans, classed attack: `27.udp_scan` 4 → 4 and `27.nmap_udp_scan` 83 → 83. The alerts' content changed: each event now also lists `udp.p_data`.
- `EXPECT` lines: `check/expect/27.nmap_udp_scan.csv` and `check/expect/27.udp_scan.csv`. An upstream pull request carrying the fix must regenerate both (same alerts, one more attribute per event).

## Field effect (estimate, not a replay)

The fix would have removed all 728 rule-27 alerts logged since the fork engine went live: 651 on the affected workstation and 77 on the second one. This is an estimate from the alerts' content; no capture of those bursts exists. The basis:

- 19 alerts name 255.255.255.255 as the target. The fixed rule never counts a datagram to that address: certain from the alert alone.
- 709 alerts name a workstation as the source and a Tailscale peer's public address as the target. The session records put the workstation's Tailscale port on one side (41641, or the userspace daemon's 45272) and the peer's candidate ports on the other. The field capture shows that the daemons' traffic to several ports of one peer is disco pings, and nothing else; their WireGuard traffic goes to one chosen port at a time. These alerts are removed if their chains were disco pings too, which is what the capture shows but cannot prove for the morning bursts.

Over the 3 days, 652 more alerts named the LAN gateway's DNS replies. The fork's initiator condition, deployed before this review, already removes those.

## Artifacts

- Fixed rule: `rules/27.udp_scan.xml` (property id 27, header comment says what changed)
- Original: `rules/27.udp_scan.upstream.xml`, superseded
- Request: `brief.md`, `feedback.json`, `feedback-validation.txt`, `questions.md`
- Audit: `research.md`; traces: `traces.md`, `session-shape.txt`
- Saved outputs: `recall-guard.txt`, `candidates.txt`, `regression-before.txt`, `regression-after.txt`, `regression-diff.txt`, `regression-classes.txt`

## Limits and assumptions

- **Known evasion, measured: disco prefix.** A UDP scan whose every probe starts with the 6 magic bytes is not counted (`nmap-udp-scan-disco-prefix`, 101 → 0). Closed ports still answer such probes with ICMP port unreachable, so the scan still works; it only loses nmap's protocol payloads.
- **Known evasion, measured: broadcast target.** Probes sent to 255.255.255.255 or a multicast group are not counted (`udp-scan-broadcast`, 97 → 0). Subnet-directed broadcasts (x.y.z.255) still count: the rule cannot know the prefix length.
- **Known evasion, no trace: pacing.** A scan paced more than 10 ms per probe is not counted, as in the original.
- **Remaining false positive, measured: UDP traceroute** (`udp-traceroute`, 13 → 13). It is not in the field alerts; the triage flagged it, and it needs its own fix (rising TTLs or the 33434+ range).
- **Field effect not replayed.** The field capture did not reach the threshold, and Tailscale was not touched to provoke a path-discovery round. The reproductions are edited from the capture's real disco pings, timed as one round over the ports the field alerts name.
- **Tailscale only.** Other peer-to-peer software that probes many ports of one peer at once (other VPN meshes, WebRTC ICE checks, games) is not covered. None appears in the field alerts.
- IPv4 only, as the original. The magic check needs the first 14 bytes of the datagram in the capture; a snap length below that counts the datagram as a probe.
- Run time and memory under load were not measured. The engine now copies the UDP header and data of every UDP datagram into its message, and the function runs on UDP datagrams.
- Memory checking is valgrind only.
- The lab traces use nmap 7.95 and Linux traceroute 2.1.6 on a Docker network. The crafted and edited traces are synthetic in their timing.

## Decision

Ship the fixed rule as PARTIAL. Next steps:

1. Replace rule 27 in the deployment with `rules/27.udp_scan.xml` and watch its count. The expected count is about 0 a day on both workstations while the VPN keeps running path discovery.
2. Regenerate `check/expect/27.udp_scan.csv` and `check/expect/27.nmap_udp_scan.csv` in the fork's pull request (one more attribute per event, same alerts).
3. Review the UDP traceroute false positive on its own (`research.md` § 11), and the 10 ms pacing limit with rules 26 and 41-47 (the rule-40 review's finding).
