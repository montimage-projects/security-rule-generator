# Research notes — rule 27, UDP scan

Run date 2026-11-25. Test bed: the mmt-security fork at 1f4a603 (1.2.22), the commit the deployment runs, built in an Ubuntu 24.04 container with MMT-DPI 1.10.3 (the probe's DPI version), no network. All alert counts below come from `recall-guard.txt`, `candidates.txt` and `regression-diff.txt`; field counts come from the deployment's Loki, read only. Addresses of the monitored network and of the VPN peers are replaced by documentation addresses: 192.0.2.10 the affected workstation, 192.0.2.11 the second workstation, 192.0.2.1 the LAN gateway, 192.0.2.20 and 192.0.2.21 other LAN hosts, 198.51.100.7 / .8 / .9 and 203.0.113.5 the public addresses of four Tailscale peers.

## 1. The request

One sentence, relayed by the operator's assistant: review the rules with the most alerts in the last few days (`brief.md`). `validate_feedback.py --from-text` read it as rule 27, type `false_positive`. The review then wrote the richer `feedback.json` (origin `fork`, commit 1f4a603, the Loki counts summarised, two alerts as samples with addresses replaced); it validates with one warning, `MISSING_EVIDENCE evidence.pcaps` (`feedback-validation.txt`).

## 2. The original and its baseline

Origin `fork`: the original is `rules/27.udp_scan.xml` of the test bed's own repository (montimage-projects/mmt-security) at 1f4a603. The test bed is that commit, so `cmp` with the test-bed file gives `identical`. The deployed probe image's `27.udp_scan.so` embeds the sha256 of its source XML, and it is the sha256 of this file. The regression snapshots `--replace 27`.

## 3. What the rule does

`rules/27.udp_scan.upstream.xml`: a chain of 4 events, each step at most 10 ms after the previous one (`delay_min="0+"`, strictly later). Every event is an IPv4 UDP datagram sent by the side that opened its session (`ip.src == ip.client_addr`: mmt-dpi takes the sender of a session's first packet as its client); events 2-4 must have the source and destination address of event 1 and a destination port different from every earlier event's. It alerts once per qualifying chain, so a scan of 100 ports gives about 100 alerts (`nmap-udp-scan`: 99).

| # | Assumption in the rule | Why it is wrong in the field |
|---|---|---|
| a | One source sending to 4 ports of one address within milliseconds is a port scan. | A peer-to-peer VPN does exactly that: Tailscale pings every candidate endpoint (address and port) of a peer at once from its single UDP socket, and a peer site behind NAT exposes many ports on one public address. |
| b | The destination is one host. | A broadcast to 255.255.255.255 reaches every host of the segment; LAN discovery protocols send one datagram on several ports at once. |
| c | The client of each session is the prober. | Holds for both field cases: the VPN daemon and the discovery client really do open those sessions. The fork's initiator condition already removed the case where it is wrong (a server's replies, § 4). |

## 4. Field evidence (rung 1, read from Loki)

Read only, `{kind="alert", origin="live"} | rule_id="27"`, at 17:00 UTC on 2026-11-25.

**Since the fork engine went live (2026-11-24 21:43Z): 728 alerts**, all HIGH.

| Host | Direction | Alerts | Source → target | Session record (latest for the pair) | What it is |
|---|---|---|---|---|---|
| affected workstation | outbound | 451 | 192.0.2.10 → 198.51.100.7 | client 192.0.2.10 port 41641 → ports 6334, 41643, 15371, 41644 (and the peer's 1701 → 41641) | the system Tailscale daemon (UDP 41641) pinging one peer site's candidate ports |
| affected workstation | outbound | 181 | 192.0.2.10 → 198.51.100.8 | between the workstation's port 45272 and the peer's port 25879; other peer ports 25847-26913 | the second, userspace Tailscale daemon (random port 45272 on this run) and a peer behind a NAT that maps each flow to a new port |
| affected workstation | local | 19 | 192.0.2.20 → 255.255.255.255 | client ports 59645, 10004; target ports 27015, 10004, 22222, 52007 | a LAN host's discovery broadcasts (game and media discovery ports) |
| second workstation | outbound | 77 | 192.0.2.11 → 198.51.100.9 | client 192.0.2.11 port 41641 → ports 14773, 41642, 1422 | its Tailscale daemon pinging one peer's candidate ports |

MonPot's count for the second workstation was 58: the 19 alerts it logged between 22:00 and 23:00 UTC on 2026-11-24 are counted here from 21:43Z; its probe may have switched to the fork engine later than the first one.

Alerts come in bursts: on the affected workstation 110, 295, 41, 94 and 91 per hour from 06:00 to 11:00 UTC, 11 at 13:00, and 9 overnight; on the second workstation between 22:00 and 02:00 UTC.

**Over 3 days: 1,583 alerts**, 1,446 on the affected workstation (737 local, 709 outbound) and 137 on the second (12 local, 125 outbound). The local share before the fork engine was the LAN gateway's DNS replies: 652 alerts named 192.0.2.1 → 192.0.2.10 (gateway port 53 to the workstation's ephemeral ports; 12 more on the second workstation). The fork's initiator condition already removes them: in the field capture below the gateway's replies reach 14 distinct ports within 10 ms and the original fork rule gives 0 alerts. The other pre-fork alerts are the same Tailscale peers (plus a fourth peer, 203.0.113.5, 52 alerts with no session record) and two LAN hosts' broadcasts (63 and 22).

Session records are what the deployment's relay knows of an address pair (the latest session it saw), not the alerting datagram itself, so they show the ports involved, not each alert's chain.

## 5. What the traffic is (field capture)

A 15-minute capture of all UDP on the affected workstation, taken during the review (`traces.md`). It holds the Tailscale daemons' traffic and the LAN's discovery traffic (NetBIOS, DHCP, SSDP and mDNS multicast, IPv6 DHCP), WireGuard to one server port of another VPN, and DNS.

- Disco messages: 520. Every one starts with the 6-byte disco magic `54 53 F0 9F 92 AC` ("TS" and U+1F4AC), then the sender's 32-byte disco public key, a nonce and the sealed message: 104, 118 or 132 bytes of UDP for the pings seen. The system daemon sent 242 pings from port 41641 to 198.51.100.7, on 16 distinct destination ports in 15 minutes, in rounds of 2-4 pings within a millisecond; the peer answered with disco messages from all 16.
- WireGuard messages (445 datagrams of that shape): the system daemon sent its WireGuard traffic to the one endpoint it had chosen, two ports of its peer one after the other in 15 minutes, never two ports within the same 10 s.
- No round in the capture reached 4 distinct ports within 10 ms, so the original rule gives 0 alerts on it (`own-host-udp-15min`, 0 → 0). The field alerts came in the morning and early afternoon; the capture was taken at 17:00 UTC, and the review did not touch Tailscale to provoke a round.
- No traceroute, mDNS or SSDP datagram reaches the rule: multicast discovery goes to one port, and SSDP replies come from port 1900 to one of the workstation's ports each time.

## 6. Reproduction (BEFORE)

| Trace | Kind | Original |
|---|---|---|
| `tailscale-disco-burst-6`, `-16`, `tailscale-userspace-burst` (EDITED from the field capture's own disco pings) | benign | 3, 13, 3 |
| `broadcast-discovery` (CRAFTED, the field alerts' ports) | benign | 1 |
| `own-host-udp-15min` (field capture) | benign | 0 |
| `udp-traceroute` (lab, Linux traceroute) | benign, not this complaint | 13 |
| `stock-27-dns-burst` (stock check) | benign | 0 |
| every UDP scan (lab, stock, crafted) | attack | 3 to 99 |
| TCP scans, IP protocol scan, UDP fragments | silent | 0 each |

A path-discovery round over N candidate ports gives N − 3 alerts. The complaint is reproduced with real disco packets on edited timing (rung 4), at the density the field alerts imply. The field capture alone did not reach the threshold.

## 7. Root cause

Class `logic / missing state`: the rule counts the right fields (distinct destination ports of one source on one target, fast) but cannot tell a VPN's path discovery or a LAN broadcast from a port scan, because both have that shape. Not `direction / initiator`: the VPN daemon really opens those sessions; the initiator condition the fork added is right and stays. Not `threshold`: one discovery round reaches 16 distinct ports in 4.5 ms (`tailscale-disco-burst-16`), and the lab nmap scans reach 20-24 per 10 ms chain while the stock 27.udp_scan check reaches only 5 (`session-shape.txt`); no count separates them with any margin.

What does separate them is in the datagram: every Tailscale path-discovery probe is a disco message, which starts with a fixed 6-byte magic, and a broadcast is not one host.

## 8. Discriminators, and how each is evaded

| Discriminator | What it does | Evasion or cost |
|---|---|---|
| Payload starts with the disco magic | Removes every Tailscale path-discovery probe, whatever port either daemon uses. | A scanner that prefixes every probe with the magic (`nmap -sU --data 5453f09f92ac...`, `nmap-udp-scan-disco-prefix` 101 → 0). The probes still reach the ports and closed ports still answer with ICMP unreachable, so the scan works; only open-port detection by protocol payload is lost. |
| Destination is 255.255.255.255 or a multicast group | Removes LAN discovery broadcasts. | A "scan" sent to the broadcast address (`udp-scan-broadcast` 97 → 0). It reaches every host of the segment; it is not a scan of one host's ports. Subnet-directed broadcasts (x.y.z.255) are not excluded: the rule cannot know the prefix length. |
| Source port 41641 | Removes the system Tailscale daemon only. | `nmap -sU -g 41641` (`nmap-udp-scan-sport41641` 96 → 0). Misses the userspace daemon, whose port is random (`tailscale-userspace-burst` 3 → 3), and any Tailscale node configured with another port. |
| WireGuard message shape (first byte 1-4, three zero bytes) | Nothing measured: WireGuard goes to one endpoint. | A scanner prefixing `01 00 00 00`; adds evasion surface for no measured gain. |
| More distinct ports | — | Rejected (§ 7). |
| ICMP port unreachable answers | A scan of closed ports draws them; path discovery to dead NAT mappings draws silence. | A filtered target gives none, so scans of firewalled hosts are lost; the rule would need the reverse direction. Not tried. |

## 9. Candidates measured

Five candidates, same 21 traces (`candidates.txt`). All keep the original chain and add one condition to its 4 events.

| Candidate | Benign traces still alerting (of the 4 the original alerts on, traceroute excluded) | Attack traces lost (of 7) | Evasion traces still seen (of 2) |
|---|---|---|---|
| A — disco magic | 1 (`broadcast-discovery`) | 0 | 1 |
| B — broadcast/multicast | 3 (the Tailscale traces) | 0 | 1 |
| **C — A + B (chosen)** | **0** | **0** | **0** |
| D — source port 41641 | 2 (`tailscale-userspace-burst`, `broadcast-discovery`) | 1 (`nmap-udp-scan-sport41641`) | 2 |
| E — C + WireGuard shape | 0 | 0 | 0 |

`udp-traceroute` alerts 13 → 13 under every candidate: not part of this complaint (§ 11).

Choice: **C**. It removes every reproduced field false positive and keeps every attack trace at the original's count. E measures the same with a larger evasion surface. D loses a real scan and misses the userspace daemon. A and B each leave one of the two field causes.

## 10. Notes on the chosen rule

- `#em27_probe(udp.p_data, ip.dst)` is called in each of the 4 events. It returns 0 for a datagram to 255.255.255.255 or to 224.0.0.0/4, and for one whose payload (`udp.p_data` + 8, the UDP header skipped) starts with the disco magic; 1 otherwise. Stateless; no table, no lock.
- The payload attribute was chosen by measurement:
  - `udp.p_payload` is absent on an empty datagram without Ethernet padding (a capture on the sending host), and an event that reads an absent attribute is never evaluated: a probe function in such an event ran 0 times on the 6 datagrams of `udp-scan-unpadded`, 6 times on the same datagrams padded to 60 bytes.
  - `ip.p_payload` is present on every packet but makes the engine copy the IP payload of every packet, TCP included, into each message. The reassembled TCP streams that rules 97, 200, 208 and 216 read then no longer fit in the message ("Reassembled TCP stream ... is too big ... it is skipped"); that version's regression diff FAILED on 7 checks, and on 97.http2_hpack_bomb rule 97 went from 50 alerts to 0.
  - `udp.p_data` (the UDP header and data) is present on every UDP datagram and copied only for UDP: same alert counts as the `ip.p_payload` version on all 21 traces, and no other rule's alert changed on the 97 stock checks.
- The copied length is checked with `mmt_mem_size()` before reading 14 bytes, so a capture truncated below the magic is read safely (it counts as a probe).
- Each alert now also lists `udp.p_data` among its events' attributes (the alert content of the two stock UDP-scan checks changed, not their count).
- IPv4 only, as the original. Compiles with `-Werror`; valgrind clean on all 21 traces (`recall-guard.txt`).

## 11. Not this complaint, measured

- **UDP traceroute** (the triage's hypothesis for rule 27): confirmed. Linux traceroute sends 16 probes at once, each from its own source port, to ports 33434-33449 of one target; the original alerts 13 times (`udp-traceroute`) and so does the fixed rule. It is not in the field alerts (no alert names a port of that range in the session records). A fix would key on the probes' rising TTLs or the 33434+ range; left for its own review.
- **Pacing.** The 10 ms chain misses UDP scans paced more than 10 ms apart, as the rule-40 review measured for the TCP SYN chain; unchanged here and declared as a known evasion with no trace.
- **DNS replies of the gateway**: the 652 pre-fork alerts are already gone with the fork's initiator condition (§ 4).
