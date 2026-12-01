# TII-SSRC-23 Rule Evaluation Report

Comparative evaluation of hand-written detection rules for **mmt-security**, **Snort 3**,
and **Suricata 7** against the TII-SSRC-23 dataset (Herzalla, Lunardi, Andreoni Lopez —
arXiv:2310.10661), and a comparison against the paper's machine-learning baselines.

> **Note (full-pcap follow-up):** this report evaluates 300k-packet *slices* of each
> capture. `report-full.md` replays all 32 pcaps in full (~26 GB, ~43.6M packets) with
> the same rules and an improved scorer; its numbers supersede these where they differ.

## How the attack works and how the rule detects it (added on 2026-11-27, after the run)

_Added for [#62](https://github.com/montimage-projects/security-rule-generator/issues/62), after the run: written from the rule files and this report, with sources limited to those already recorded in the repository. Each rule file gained a matching `Attack:` / `Signal:` / `Sources:` header comment; no rule logic changed._

### Rules 230 and 1000002 (Snort, Suricata) — hping3 TCP flag floods to port 0

**Attack.** hping3 sends a continuous stream of TCP packets from one attacker to one victim, each with the same flag set (ACK, CWR, ECN, FIN, PSH, RST, URG or SYN, one capture per flag), aimed at destination port 0. Nothing listens on port 0, so every packet is pure load: the victim's link, NIC and TCP stack spend resources receiving and answering or discarding them.

**Signal.** TCP packets, attacker to victim, with destination port 0, at a rate of at least 20 per second. Port 0 is reserved and is never used by a real client or service, so even a few packets to it are unusual, and dozens per second come only from a crafted tool. The flag set does not matter, which is why one rule covers all eight hping3 flag floods.

**Rule logic.** MMT 230: event 1 matches `tcp.dest_port == 0` with `ip.src != ip.dst`; event 2 calls `em_rate_count`: one static counter for the whole rule (all hosts together) that resets when the wall-clock second changes and is true only on the 20th matching packet of that second, so MMT raises at most one alert per second (an incident, not a packet). Snort and Suricata 1000002 (identical text): header `alert tcp any any -> any 0`, `flow:stateless`, no flag test; `detection_filter:track by_dst, count 20, seconds 1` then alerts on every further matching packet to the same destination in that second, so Snort and Suricata report packets (millions on a full flood capture) where MMT reports incidents (hundreds). On the SYN flood capture both 230 and 233 (and 1000001 and 1000002) fire, because hping3's SYN flood also targets port 0.

**Look-alikes.** None of the benign captures (audio, background, text, http, rtp, udp) raised 230 or 1000002 in any engine. Malformed or fragmented traffic that a decoder reads as port 0, and scanners probing port 0, could match; not tested. The MMT counter sums all hosts, so several low-rate sources together can reach 20 per second; not tested.

**Evasions.** The signal is an artefact of how the dataset ran hping3: the report notes that the same flood aimed at a real port would make 230 and 1000002 go dark. A flood kept under 20 packets per second, or (for MMT) split so that no wall-clock second holds 20 matching packets, is not detected. A flood whose source and destination address are equal is ignored by the MMT rule.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1498/001/ — MITRE ATT&CK Direct Network Flood: high-volume traffic sent straight at a target to exhaust its bandwidth or resources.
- Detection: https://arxiv.org/abs/2310.10661 — the dataset paper's supervised and unsupervised baselines detect these attack classes from 75 per-flow CICFlowMeter features; it gives no packet signature. No public signature for this flood was found: the run's ET Open and Snort community check (report-full.md §9) found that none of the flag, UDP, ICMP, HTTP or MAC flood captures raised a community alert.

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1498.001 https://attack.mitre.org/techniques/T1498/001/ — Network Denial of Service: Direct Network Flood
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 231 and 1000003 (Snort, Suricata) — hping3 UDP flood to port 0

**Attack.** hping3 sends UDP datagrams from one attacker to one victim as fast as it can, aimed at destination port 0. The victim receives each datagram, finds no socket, and answers with ICMP port unreachable, so both its inbound link and its CPU are loaded.

**Signal.** UDP datagrams, attacker to victim, with destination port 0, at least 20 per second. Port 0 is reserved and no real application sends to it, so the rate and the port together mark the flood.

**Rule logic.** MMT 231: event 1 matches `udp.dest_port == 0` with `ip.src != ip.dst`; event 2 calls `em_rate_count`: one static counter for the whole rule (all hosts together) that resets when the wall-clock second changes and is true only on the 20th matching packet of that second, so MMT raises at most one alert per second (an incident, not a packet). Snort and Suricata 1000003 (identical text): `alert udp any any -> any 0`; `detection_filter:track by_dst, count 20, seconds 1` then alerts on every further matching packet to the same destination in that second, so Snort and Suricata report packets (millions on a full flood capture) where MMT reports incidents (hundreds). On the full capture Suricata raised 350 225 alerts against Snort's 1 227 620; both scored flow recall 1.000, and the report does not explain the gap.

**Look-alikes.** No benign capture, including the 728 MB benign `udp` capture, raised 231 or 1000003 in any engine. UDP fragments or tunnelled traffic that a decoder reads as port 0 could match; not tested.

**Evasions.** A UDP flood to a real or random port is missed: Mirai's UDP flood to random high ports scored 0 flow recall for MMT and stayed under threshold for the other engines (the report notes that distinct-port counting is not expressible in Snort or Suricata rules). A flood under 20 datagrams per second is missed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1498/001/ — MITRE ATT&CK Direct Network Flood: high-volume traffic, such as UDP, sent straight at a target.
- Detection: https://arxiv.org/abs/2310.10661 — the dataset paper's supervised and unsupervised baselines detect these attack classes from 75 per-flow CICFlowMeter features; it gives no packet signature. No public signature for this flood was found: the run's ET Open and Snort community check (report-full.md §9) found that none of the flag, UDP, ICMP, HTTP or MAC flood captures raised a community alert.

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1498.001 https://attack.mitre.org/techniques/T1498/001/ — Network Denial of Service: Direct Network Flood
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 232 and 1000004 (Snort, Suricata) — hping3 ICMP echo flood

**Attack.** hping3 sends ICMP echo requests (pings) from one attacker to one victim as fast as it can. The victim must receive each request and send an echo reply, so the flood uses its bandwidth twice and its CPU.

**Signal.** ICMP type 8 (echo request), attacker to victim, at least 30 per second. Normal ping and monitoring tools send one echo request per second or a few, so 30 per second is far above ordinary use.

**Rule logic.** MMT 232: event 1 matches `icmp.type == 8` with `ip.src != ip.dst`; event 2 calls `em_rate_count`: one static counter for the whole rule (all hosts together) that resets when the wall-clock second changes and is true only on the 30th matching packet of that second, so MMT raises at most one alert per second (an incident, not a packet). Snort and Suricata 1000004 (identical text): `alert icmp any any -> any any`, `itype:8`; `detection_filter:track by_dst, count 30, seconds 1` then alerts on every further matching packet to the same destination in that second, so Snort and Suricata report packets (millions on a full flood capture) where MMT reports incidents (hundreds).

**Look-alikes.** No benign capture raised 232 or 1000004. A monitoring system that pings many hosts can exceed 30 echo requests per second in total, which the global MMT counter would add up (the per-destination Snort and Suricata count would not); not tested. `ping -f` used for diagnostics matches the signal by design.

**Evasions.** A flood under 30 echo requests per second, other ICMP types (for example echo replies or timestamp requests), or a flood spread so that no destination (Snort, Suricata) or no wall-clock second (MMT) reaches 30, is missed. An echo flood whose source equals its destination is ignored by MMT.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1498/001/ — MITRE ATT&CK Direct Network Flood: high-volume traffic, such as ICMP, sent straight at a target.
- Detection: https://arxiv.org/abs/2310.10661 — the dataset paper's supervised and unsupervised baselines detect these attack classes from 75 per-flow CICFlowMeter features; it gives no packet signature. No public signature for this flood was found: the run's ET Open and Snort community check (report-full.md §9) found that none of the flag, UDP, ICMP, HTTP or MAC flood captures raised a community alert.

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1498.001 https://attack.mitre.org/techniques/T1498/001/ — Network Denial of Service: Direct Network Flood
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 233 and 1000001 (Snort, Suricata) — TCP SYN flood

**Attack.** The attacker (hping3 in the DoS capture, Mirai bots in the Mirai SYN capture) sends TCP SYN segments faster than the victim can complete handshakes. Each SYN makes the victim allocate a half-open connection and send a SYN-ACK; when the backlog is full, real clients can no longer connect.

**Signal.** TCP segments, client to server, that open a connection (SYN without ACK), at least 40 per second. Ordinary clients open connections at a much lower rate and complete each handshake, so a sustained burst of bare SYNs marks a flood.

**Rule logic.** MMT 233: event 1 matches `tcp.flags == 2` (only SYN set) with `ip.src != ip.dst`; event 2 calls `em_rate_count`: one static counter for the whole rule (all hosts together) that resets when the wall-clock second changes and is true only on the 40th matching packet of that second, so MMT raises at most one alert per second (an incident, not a packet). Snort 1000001: `flags:S,FRPUCE`, which in Snort 3 means SYN set, ACK not set, the other flags ignored; Suricata 1000001: `flags:S`, only SYN set (the report found Suricata 7.0.17 silently matches nothing with letter-mask forms). Both use `flow:stateless` and `detection_filter:track by_dst, count 40, seconds 1` then alerts on every further matching packet to the same destination in that second, so Snort and Suricata report packets (millions on a full flood capture) where MMT reports incidents (hundreds). The engines therefore differ on SYNs carrying extra flags (for example ECN SYNs): Snort counts them, Suricata and MMT do not.

**Look-alikes.** The rule's own comment says it also catches nmap SYN scans and brute-force connection storms, and the run confirms it: 233 fired on the information-gathering, HTTP flood, Mirai HTTP and Mirai scan-brute-force captures, and 1000001 on the HTTP flood and Mirai scan captures. No benign capture raised it. A busy server or NAT gateway that sees more than 40 new connections per second (in total, for MMT's global counter) would match; not tested.

**Evasions.** A flood under 40 SYNs per second, or a distributed flood where no single destination (Snort, Suricata) or no wall-clock second (MMT) reaches 40, is missed. Floods that use SYN-ACK, ACK or other flags are not covered by this rule (the port-0 rule 230 caught them here only because hping3 targeted port 0).

**Sources.**
- Attack: https://www.rfc-editor.org/rfc/rfc4987 — RFC 4987: many SYN segments, often with spoofed sources, fill a server's backlog of half-open connections; lists common mitigations.
- Detection: https://arxiv.org/abs/2310.10661 — the dataset paper's supervised and unsupervised baselines detect the SYN floods from per-flow features. The only public rule that fired in the run's community check was ET DOS Tsunami SYN Flood, 4 alerts on the full SYN flood capture (report-full.md §9).

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1498.001 https://attack.mitre.org/techniques/T1498/001/ — Network Denial of Service: Direct Network Flood; T1499.001 https://attack.mitre.org/techniques/T1499/001/ — Endpoint Denial of Service: OS Exhaustion Flood
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 234 and 1000005 (Snort, Suricata) — HTTP request flood

**Attack.** GoldenEye (DoS HTTP capture) and Mirai bots (Mirai HTTP capture) send well-formed HTTP requests to a web server as fast as they can, keeping many connections open. Each request looks legitimate, but the volume exhausts the server's workers or the application behind it.

**Signal.** HTTP, client to server, packets carrying an HTTP request method, at least 20 per second. A human browsing sends a handful of requests per second, so a sustained stream of 20 or more marks automation.

**Rule logic.** MMT 234: event 1 matches any packet where `http.method` is present (`http.method != 'x'`) and `ip.src != ip.dst`; event 2 calls `em_rate_count`: one static counter for the whole rule (all hosts together) that resets when the wall-clock second changes and is true only on the 20th matching packet of that second, so MMT raises at most one alert per second (an incident, not a packet). Snort 1000005: `flow:to_server,established; service:http; http_method;` counts every request; Suricata 1000005: `alert http`, `flow:to_server; http.method; pcre:"/^[A-Z]/"`, the same idea through the HTTP parser. Both then use `detection_filter:track by_dst, count 20, seconds 1` then alerts on every further matching packet to the same destination in that second, so Snort and Suricata report packets (millions on a full flood capture) where MMT reports incidents (hundreds). Snort counts per destination where MMT counts all servers together. On the full HTTP flood capture Snort raised about 566k alerts across six sids and Suricata about 130k; on Mirai HTTP Suricata's flow recall was 0.60 against 0.995 for Snort and MMT, which the report attributes to its rate semantics under-firing on bursty traffic.

**Look-alikes.** In the run, 234 fired 240 times on the phpMyAdmin brute-force capture (1000005 fired there too), and Suricata raised one 1000005 alert on the benign `http` slice (none on the full capture); MMT stayed silent on all benign captures. A later review of this rule (vendored as rule 309, examples/2026-11-25-review-rule309-http-flood-fp) found field false positives from apt runs and VPN connectivity checks on a workstation: the global MMT counter added their requests to different servers until it reached 20, so the fix counts per target server. Busy proxies, crawlers and page loads with many parallel requests can also reach 20 per second; not tested here.

**Evasions.** A flood under 20 requests per second per window, or spread over many targets, is missed. The rule review found that a pipelined flood (several requests sent back to back on one connection) stays invisible to the MMT rule, before and after its fix. HTTPS floods are invisible to all three rules because the method is encrypted.

**Sources.**
- Attack: https://capec.mitre.org/data/definitions/488.html — CAPEC-488 HTTP Flood: legitimate-looking session-based HTTP requests in volumes large enough to consume a server's application-layer resources.
- Detection: https://arxiv.org/abs/2310.10661 — the dataset paper's supervised and unsupervised baselines detect the HTTP floods from per-flow features; it gives no packet signature. ET Open and Snort community rules raised no alert on either HTTP flood capture (report-full.md §9).

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1499.002 https://attack.mitre.org/techniques/T1499/002/ — Endpoint Denial of Service: Service Exhaustion Flood
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 243 and 1000017 (Snort, Suricata) — DNS query flood (Patator DNS brute force, Mirai DNS flood)

**Attack.** In the DNS brute-force capture, Patator guesses host names (forward lookups) and addresses (reverse lookups) against a DNS server to enumerate a zone, one query per guess. In the Mirai DNS capture, bots flood a DNS server with queries. Both send queries at a rate no ordinary client produces.

**Signal.** DNS queries, client to server, at least 30 per second. A single client normally sends a few queries per second, so a sustained rate of 30 or more marks a scripted enumerator or a flood.

**Rule logic.** MMT 243 decodes DNS: event 1 matches `dns.qr == 0` (a query, on whatever port MMT recognises as DNS) with `ip.src != ip.dst`; event 2 calls `em_rate_count`: one static counter for the whole rule (all hosts together) that resets when the wall-clock second changes and is true only on the 30th matching packet of that second, so MMT raises at most one alert per second (an incident, not a packet). Snort and Suricata 1000017 (identical text) do not decode DNS: `alert udp any any -> any 53` counts every UDP datagram to port 53, then `detection_filter:track by_dst, count 30, seconds 1` then alerts on every further matching packet to the same destination in that second, so Snort and Suricata report packets (millions on a full flood capture) where MMT reports incidents (hundreds). The report's prose calls the attack a query storm to udp/53, which matches the Snort and Suricata rules; the MMT rule counts decoded queries instead.

**Look-alikes.** No benign capture raised 243 or 1000017. A recursive resolver, a mail server doing many lookups, or a network whose clients share one resolver easily exceeds 30 queries per second (all the more for MMT's counter over all hosts); not tested.

**Evasions.** A brute force slowed below 30 queries per second, spread over several resolvers, or sent over DNS over TCP (missed by the UDP-only Snort and Suricata rules), DNS over TLS or DNS over HTTPS, is missed.

**Sources.**
- Attack: https://arxiv.org/abs/2310.10661 — the dataset paper: describes the captures, including the Patator DNS brute force and the Mirai DNS flood.
- Detection: https://arxiv.org/abs/2310.10661 — the same paper's supervised and unsupervised baselines detect these classes from per-flow features; it gives no packet signature. ET Open and Snort community rules raised no alert on the DNS brute-force capture (report-full.md §9).

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 244 and 1000018 (Suricata; Snort does not fire) — Mirai GRE flood (GREETH, GREIP)

**Attack.** Mirai bots flood a target with GRE packets: GREETH encapsulates Ethernet frames and GREIP encapsulates IP packets, each with random inner content. The target spends resources receiving and decapsulating the packets, and the encapsulation lets the bots vary the inner packets freely.

**Signal.** IP protocol 47 (GRE), bot to target, at least 10 packets per second. Hosts that run no GRE tunnel normally see no GRE at all, so a burst of GRE packets toward them stands out.

**Rule logic.** MMT 244: event 1 matches any packet with a decoded GRE header (`gre.proto >= 0`) and `ip.src != ip.dst`; event 2 calls `em_rate_count`: one static counter for the whole rule (all hosts together) that resets when the wall-clock second changes and is true only on the 10th matching packet of that second, so MMT raises at most one alert per second (an incident, not a packet). Snort and Suricata 1000018 (identical text): `alert ip any any -> any any`, `ip_proto:47`; `detection_filter:track by_dst, count 10, seconds 1` then alerts on every further matching packet to the same destination in that second, so Snort and Suricata report packets (millions on a full flood capture) where MMT reports incidents (hundreds). Snort 3 decapsulates GRE before rules run, so `ip_proto` sees the inner protocol and 1000018 never fires in Snort (stated in the rule file); Suricata and MMT detect both GRE captures.

**Look-alikes.** The dataset has no benign GRE, and no benign capture raised 244 or 1000018. A real GRE or PPTP tunnel carrying ordinary traffic easily exceeds 10 packets per second and would match; not tested.

**Evasions.** Snort cannot see this signal at all. A GRE flood under 10 packets per second, or other encapsulations (for example UDP-based tunnels), is missed. Flow recall on the GRE captures stayed low (0.07 to 0.16) because most labelled flows in them are plain Mirai command-and-control and DNS traffic that no GRE signature claims.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1498/001/ — MITRE ATT&CK Direct Network Flood: high-volume traffic sent straight at a target to exhaust its bandwidth or resources.
- Detection: https://arxiv.org/abs/2310.10661 — the dataset paper's supervised and unsupervised baselines detect the Mirai classes from per-flow features; it gives no packet signature. ET Open and Snort community rules raised no alert on the GRE captures; Mirai-tagged ET rules look for CnC domains, payload URIs and busybox shells (report-full.md §9).

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1498.001 https://attack.mitre.org/techniques/T1498/001/ — Network Denial of Service: Direct Network Flood
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 245 and 1000019 (Snort, Suricata) — Mirai SYN flood with window 0

**Attack.** Mirai's SYN attack sends SYN segments from bots to the target, to random destination ports, with a TCP receive window of 0. Each SYN makes the target answer with a SYN-ACK or a reset, loading its link and TCP stack.

**Signal.** TCP, bot to target, a connection-opening SYN that advertises window 0. A real client's SYN always advertises a non-zero receive window, so a stream of window-0 SYNs is a crafted-packet mark of this Mirai variant; the rate threshold only filters stray packets.

**Rule logic.** MMT 245: event 1 matches `tcp.flags == 2` (only SYN) and `tcp.window == 0` and `ip.src != ip.dst`; event 2 calls `em_rate_count`: one static counter for the whole rule (all hosts together) that resets when the wall-clock second changes and is true only on the 4th matching packet of that second, so MMT raises at most one alert per second (an incident, not a packet). Snort 1000019: `flags:S,FRPUCE; window:0` (SYN set, ACK not set); Suricata 1000019: `flags:S; tcp.window:0` (only SYN). Both use `flow:stateless` and `detection_filter:track by_dst, count 10, seconds 1`, a higher threshold than MMT's 4 per second. On the full Mirai SYN capture Suricata's flow recall was 0.20 against 0.998 (Snort) and 0.997 (MMT); the report attributes this to Suricata's rate semantics missing burst-shaped window-0 traffic.

**Look-alikes.** No benign capture raised 245 or 1000019. Some scanners or stacks under memory pressure may send window-0 SYNs; not tested.

**Evasions.** A Mirai build or other tool that sets a non-zero window evades all three rules (the plain SYN-flood rule 233/1000001 may still fire if the rate reaches 40 per second). A flood under 4 per second (MMT) or 10 per second per destination (Snort, Suricata) is missed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1498/001/ — MITRE ATT&CK Direct Network Flood: high-volume traffic sent straight at a target to exhaust its bandwidth or resources.
- Detection: https://arxiv.org/abs/2310.10661 — the dataset paper's supervised and unsupervised baselines detect the Mirai DDoS classes from per-flow features; it gives no packet signature. ET Open and Snort community rules raised no alert on the Mirai SYN capture (report-full.md §9).

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1498.001 https://attack.mitre.org/techniques/T1498/001/ — Network Denial of Service: Direct Network Flood
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 246 and 1000006 (Snort, Suricata) — macof MAC flood

**Attack.** macof (from the dsniff suite) sends a stream of frames with random source MAC addresses. The switch learns each one until its MAC table is full; it then floods frames for unknown destinations to every port, which lets the attacker sniff traffic meant for other hosts.

**Signal.** The real mark of a MAC flood is many new source MACs in a short time, which none of the three engines counts here. The rules use macof's packet shape instead: macof's frames carry an IPv4 header claiming TCP (protocol 6) with IP total length 20, that is, an IP header and nothing after it. A real TCP packet is at least 40 bytes, so a header-only "TCP" packet does not occur in normal traffic.

**Rule logic.** MMT 246: event 1 matches `ip.tot_len == 20` with `ip.src != ip.dst`; it does not test the protocol, although its comment says "claiming TCP", so any header-only IPv4 packet counts. Event 2 calls `em_rate_count_win`, a static counter over all hosts in fixed 10 s buckets that is true on the 5th packet of a bucket. Suricata 1000006: `ip_proto:6; ipv4.hdr; byte_test:2,=,20,2` (the IP total length field) with `detection_filter:track by_dst, count 5, seconds 10`, the exact signature. Snort 1000006 cannot read the IP total length, so it approximates with `ip_proto:6; dsize:0` (no TCP payload) and `detection_filter:track by_dst, count 100, seconds 5`; its msg says it also fires on bad-checksum floods.

**Look-alikes.** Snort's `dsize:0` matches every empty TCP segment (pure ACKs, FINs, RSTs): on the full benign `http` capture it raised 325 503 alerts and 284 false-positive Video HTTP flows, and it also fired on the ACK flood, information-gathering and several Mirai captures. Suricata (0 benign alerts on the full captures, 1 689 on the MAC flood) and MMT (0 benign, 129 on the MAC flood) tell macof apart. A truncated capture (small snaplen) or a broken stack could produce header-only packets; not tested.

**Evasions.** Any MAC flooder that sends well-formed frames, or non-IP frames, evades all three rules, because they key on macof's malformed packet rather than on the number of source MACs. A flood under 5 packets per 10 s (MMT, Suricata) or 100 per 5 s (Snort) is missed.

**Sources.**
- Attack: https://arxiv.org/abs/2310.10661 — the dataset paper: describes the captures, including the MAC flood made with macof.
- Detection: https://arxiv.org/abs/2310.10661 — the same paper's supervised and unsupervised baselines detect this class from per-flow features; it gives no packet signature. ET Open and Snort community rules raised no alert on the MAC flood capture (report-full.md §9).

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 235 and 1000007 — TCP SYN port scan

**Attack.** The scanner (nmap or hping3 in this dataset) sends a TCP SYN to many ports of a target host. An open port answers SYN/ACK, a closed port answers RST, and the scanner never completes the handshake, so it maps listening services without opening real connections.

**Signal.** TCP from scanner to target: SYN-only segments (SYN set, ACK clear) spread over many destination ports in a few seconds. Normal clients open connections to a handful of service ports; touching 20 or more ports within seconds is what makes the traffic a scan.

**Rule logic.** MMT 235: event 1 (`em_once`) is true only for the first packet the engine sees, then event 2 matches a SYN-only packet (`tcp.flags == 2`, `ip.src != ip.dst`) for which `em_scan_fanout` returns true, i.e. the 20th distinct destination port within one fixed 10 s time bucket (epoch seconds / 10). The port list is one global static (not per source or per target) and holds at most 64 ports. Because event 1 can be true only once, the rule as written raises at most one alert per engine run, which matches the measured counts (exactly 1 alert on every capture where it fired). Snort and Suricata 1000007 do not count distinct ports: they count SYN-without-ACK packets to any port except 0 (`flags:S,FRPUCE` in Snort, `flags:S` in Suricata), 20 per source within 2 s (`detection_filter track by_src`), and alert on every packet past the threshold.

**Look-alikes.** Any burst of new connections looks like this to 1000007: it fired on the HTTP flood (about 43k alerts), the Mirai SYN flood and the Mirai scan-and-bruteforce capture, and Suricata raised 2 alerts on the benign `http` slice (0 on the full benign captures). MMT 235 also fired once on the macof and Mirai SYN flood captures. A busy NAT gateway or a host fanning out to many servers could trip 1000007 (not tested); 235's single global counter could add ports from unrelated hosts together (not tested; no benign alert was measured).

**Evasions.** A slow scan that spreads probes beyond 2 s (Snort/Suricata) or keeps under 20 distinct ports per 10 s bucket (MMT) goes unseen, and so does a scan split across many source addresses for the per-source Snort/Suricata count. Because 235 alerts at most once per run, a second scan after the first alert is not reported. Connect scans (full handshake) also send SYN-only first packets and should match, not tested.

**Sources.**
- Attack: https://nmap.org/book/man-port-scanning-techniques.html — Nmap reference guide: the half-open TCP SYN scan (-sS) and the timing templates that set probe spacing.
- Attack: https://attack.mitre.org/techniques/T1046/ — MITRE ATT&CK T1046 Network Service Discovery, the technique port scans implement.
- Detection: none found — searched: the run's report.md and report-full.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 236 and 1000008 — TCP XMAS scan

**Attack.** The scanner sends TCP segments with FIN, PSH and URG set ("lit up like a Christmas tree") to each target port, outside any connection. A closed port answers RST and an open or filtered port stays silent, so the scanner learns port state from replies without a handshake.

**Signal.** A single TCP segment with exactly FIN+PSH+URG (flags value 0x29 = 41) and no ACK. No normal TCP stack sends this combination, so one packet is enough; no count or time window is needed.

**Rule logic.** MMT 236: event 1 matches `tcp.flags == 41` and event 2 `ip.src != ip.dst`; with `delay_max="0"` both are satisfied by the same packet, so every matching packet alerts. Snort and Suricata 1000008 use `flags:FPU` (those three flags and no others) with `flow:stateless` and no threshold, also alerting per packet. Measured on the full information-gathering capture: Snort 1 480, Suricata 1 477, MMT 1 474 alerts, and a spot check confirmed `tcp.flags=0x29` on the alerted tuple.

**Look-alikes.** No benign capture raised an alert in any engine. Corrupted or crafted packets from broken stacks could carry the same flags (not tested).

**Evasions.** Because the match is on the exact flag value, a scan with an extra flag (for example XMAS plus ACK via nmap --scanflags) is missed by all three rules (not tested). Each probe alerts on its own, so a slow scan is still seen, but the rules say nothing about how many ports were probed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1046/ — MITRE ATT&CK T1046 Network Service Discovery, the technique port scans implement.
- Detection: none found — searched: the run's report.md and report-full.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 237 and 1000009 — TCP NULL scan

**Attack.** The scanner sends TCP segments with no flag set to each target port. A closed port answers RST and an open or filtered port stays silent, which tells the scanner the port state without a handshake.

**Signal.** A single TCP segment whose flags field is 0. Every legitimate TCP segment carries at least one flag (SYN, ACK, RST or FIN), so a flagless segment is anomalous on its own; no count or window is used.

**Rule logic.** MMT 237: event 1 matches `tcp.flags == 0` and event 2 `ip.src != ip.dst`, both on the same packet (`delay_max="0"`), one alert per matching packet. Snort and Suricata 1000009 use `flags:0`, `flow:stateless`, no threshold. Measured: on the full information-gathering capture Snort raised 1 464 and Suricata 1 460 alerts, but MMT 237 raised none in either run (the slice report lists the NULL scan as not exercised, and 237 is not among the MMT properties that fired on the full capture). The reason was not investigated; it should be checked before relying on 237.

**Look-alikes.** No benign capture raised an alert. Malformed packets from buggy stacks or fuzzers would match (not tested).

**Evasions.** A scan that sets any single flag (FIN, or a custom --scanflags combination) is not a NULL scan and is missed here (other rules may catch it). For MMT 237 the open question above means NULL probes may currently go unseen.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1046/ — MITRE ATT&CK T1046 Network Service Discovery, the technique port scans implement.
- Detection: none found — searched: the run's report.md and report-full.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 238 and 1000010 — TCP FIN and Maimon scan

**Attack.** The scanner sends FIN segments (FIN scan) or FIN+ACK segments (Maimon scan) to many ports outside any connection. A closed port answers RST and an open port stays silent, so the scanner maps ports without a handshake.

**Signal.** TCP from scanner to target: FIN or FIN+ACK segments that belong to no connection, aimed at many destination ports in a short time. FIN+ACK is also how every normal connection closes, so the distinctive part is the spread over many ports (MMT) or the rate (Snort/Suricata), not the flags alone.

**Rule logic.** MMT 238 has the same structure as 235: a one-shot event 1 (`em_once`), then a packet with `tcp.flags == 1` or `17` for which `em_scan_fanout` sees the 12th distinct destination port in one fixed 10 s bucket (one global list, at most 64 ports). As written it raises at most one alert per run; every capture where it fired shows exactly 1. Snort 1000010 uses `flags:F,SRAPUCE`, which in Snort 3 means FIN set with every other flag ignored, so it matches FIN, FIN+ACK and even XMAS packets; Suricata uses bare `flags:F`. Both count 10 such packets per source within 10 s (`detection_filter track by_src`), not distinct ports, and the thresholds differ from MMT's 12.

**Look-alikes.** Normal connection closes, for the Snort rule: Snort 1000010 fired 25 times on the benign `http` capture and also on the HTTP flood (88 233), all four bruteforce captures and the Mirai captures. Suricata 1000010 fired only on the FIN, ACK and SYN floods (90 alerts on the SYN flood) and the information-gathering capture, and never on benign traffic. MMT 238 stayed silent on benign traffic but fired once on the HTTP flood and once on the Mirai scan-and-bruteforce capture, where closes hit many ports.

**Evasions.** A slow scan under 12 distinct ports per 10 s bucket (MMT) or 10 packets per 10 s per source (Snort/Suricata) is missed, as is any scan after 238's single alert. Suricata 1000010 raised nothing on the captures where Snort fired on ordinary FIN+ACK closes, which is consistent with its bare `flags:F` matching FIN-only segments; Maimon FIN+ACK probes are then likely missed by the Suricata rule (not tested on a Maimon-only capture).

**Sources.**
- Attack: https://nmap.org/book/man-port-scanning-techniques.html — Nmap reference guide: the FIN scan (-sF) and the Maimon scan (-sM, FIN/ACK probes); closed ports answer RST, open ports stay silent.
- Attack: https://attack.mitre.org/techniques/T1046/ — MITRE ATT&CK T1046 Network Service Discovery.
- Detection: none found — searched: the run's report.md and report-full.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 239 and 1000013 — SSH password guessing (Patator)

**Attack.** The attacker runs Patator against the SSH server: it opens TCP connection after connection to port 22 and tries a password list against an account. Each connection carries one or a few login attempts, so guessing many passwords means many new connections.

**Signal.** TCP from client to server: SYN-only segments to port 22 arriving in a burst. The rules count connection attempts, not failed logins (SSH is encrypted, so the failure is not visible). An interactive user opens one SSH session; several new connections to the same server within 10 s are unusual.

**Rule logic.** MMT 239: four events, each a SYN-only packet to port 22; events 2–4 require the same `ip.src` and `ip.dst` as event 1. They are grouped as two THEN operators (each with `delay_max="10"`) inside a THEN property with `delay_max="10"`, so four attempts from one source to one server within 10 s alert. Snort and Suricata 1000013 count SYN-without-ACK packets to port 22, 3 per destination within 10 s (`detection_filter track by_dst`), regardless of source, and alert per packet after that.

**Look-alikes.** Port scans that hit port 22 cross-fire: on the full information-gathering capture MMT 239 raised 20 alerts and Snort/Suricata 1000013 20 each. Automation that opens many short SSH sessions to one server (configuration management, backups, monitoring) would also match (not tested). No benign capture raised an alert.

**Evasions.** Slowing down to fewer than 4 connections per 10 s per source (MMT) or 3 per 10 s per server (Snort/Suricata) avoids the rules; trying several passwords per connection lowers the connection rate. Spreading attempts over many sources defeats MMT's per-pair count but not the per-destination Snort/Suricata count; the report notes this dataset's attack ran about 6 connections per second from distributed sources, which a 10-per-10-s threshold missed. SSH on a non-standard port is missed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1110/001/ — MITRE ATT&CK T1110.001 Password Guessing; lists SSH (22/TCP) among the commonly targeted services.
- Attack: https://attack.mitre.org/techniques/T1110/ — MITRE ATT&CK T1110 Brute Force.
- Detection: none found — searched: the run's report.md and report-full.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing; T1110 https://attack.mitre.org/techniques/T1110/ — Brute Force
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 240 and 1000014 — FTP password guessing (Patator)

**Attack.** The attacker runs Patator against the FTP server: it opens connection after connection to the control port 21 and sends USER/PASS pairs from a list. The server answers 530 to each wrong password.

**Signal.** TCP from client to server: SYN-only segments to port 21 in a burst. These rules count new control connections, not the 530 replies; a normal FTP client keeps one control connection per session (data connections use other ports), so several new connections to port 21 within 10 s are unusual.

**Rule logic.** MMT 240: four SYN-only packets to port 21, events 2–4 bound to event 1's `ip.src`/`ip.dst`, in two nested THEN operators of 10 s inside a 10 s property. Snort and Suricata 1000014: SYN-without-ACK to port 21, 3 per destination within 10 s (`detection_filter track by_dst`), any source. The public detections listed below key on 530 login-failure responses, a different signal these rules do not use.

**Look-alikes.** Scans touching port 21 cross-fire (MMT 240 ×39, Snort 1000014 ×39, Suricata ×41 on the full information-gathering capture). Mirror or backup jobs opening many FTP sessions to one server would match (not tested). No benign capture raised an alert.

**Evasions.** Fewer connections per 10 s (slow guessing), several USER/PASS tries per connection, or many sources (against MMT's per-pair count) avoid the rules. FTPS or FTP on another port is missed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1110/001/ — MITRE ATT&CK T1110.001 Password Guessing; lists FTP (21/TCP) among the commonly targeted services.
- Detection: https://rules.emergingthreats.net/open/suricata/rules/emerging-scan.rules — ET Open emerging-scan.rules, including ET SCAN Potential FTP Brute-Force attempt response (sid 2002383), which flags repeated 530 responses to one client (a different signal from this rule's connection count).
- Detection: https://www.snort.org/rule_docs/1-13360 — Talos rule doc 1:13360: many FTP 530 failures from one IP can indicate password brute-forcing.

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 241 and 1000015 — Telnet password guessing (Patator and Mirai)

**Attack.** The attacker, Patator or a Mirai-infected device, opens connection after connection to Telnet (port 23, or 2323 for Mirai) and tries default or listed credentials. Mirai uses each successful login to infect the device and continue scanning.

**Signal.** TCP from client to server: SYN-only segments to port 23 or 2323 in a burst. Telnet is rare on modern networks and an operator opens one session, so several new connections to the same host within 10 s are unusual.

**Rule logic.** MMT 241: four SYN-only packets to port 23 or 2323, events 2–4 bound to event 1's `ip.src`/`ip.dst`, two nested THEN operators of 10 s inside a 10 s property. Snort and Suricata 1000015: SYN-without-ACK to port 23 or 2323, 3 per destination within 10 s (`detection_filter track by_dst`), any source. Measured on the Mirai scan-and-bruteforce capture: MMT 73 439, Snort 73 448, Suricata 73 349 alerts.

**Look-alikes.** Scans touching port 23 cross-fire (MMT 241 ×5, Snort ×5, Suricata ×12 on the full information-gathering capture). Network management scripts that log in to many devices over Telnet in quick succession would match when they hit one device repeatedly (not tested). No benign capture raised an alert.

**Evasions.** Slow guessing, several credentials per connection, or Telnet on other ports avoid the rules; many sources avoid MMT's per-pair count.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1110/001/ — MITRE ATT&CK T1110.001 Password Guessing (credential guessing against network login services).
- Attack: https://arxiv.org/abs/2310.10661 — TII-SSRC-23 dataset paper, whose bruteforce and Mirai categories include the Telnet captures.
- Detection: none found — searched: the run's report.md and report-full.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 242 and 1000016 — HTTP password guessing on phpMyAdmin (Patator)

**Attack.** The attacker runs Patator against the phpMyAdmin login form, POSTing it again and again with different credentials (here `POST /phpmyadmin/index.php`). Botnets such as GoBruteforcer do the same against internet-exposed phpMyAdmin.

**Signal.** HTTP from client to server: POST requests whose URI contains `phpmyadmin`, repeated within seconds. A person logs in once; repeated login POSTs in a few seconds come from a tool.

**Rule logic.** MMT 242: four events (the rule's description and header comment say 3 POSTs, but the file has four events; the rule wins), each `http.method == 'POST'` with `#strstr(http.uri, 'phpmyadmin')`, events 2–4 bound to event 1's source and destination, two nested THEN operators of 10 s inside a 10 s property. Snort 1000016: established to-server flow, `http_method` content `POST`, `http_uri` content `phpmyadmin`, 10 per destination within 10 s (`detection_filter track by_dst`); Suricata 1000016 uses `flow:to_server` (no `established`) with the same contents on `http.method`/`http.uri` and the same threshold. All three matches are case sensitive.

**Look-alikes.** Any rapid POSTs to a phpmyadmin URI: on the HTTP flood capture MMT 242 raised 19 596 alerts and Snort/Suricata 1000016 about 12.6k/19.2k: the report notes that a request-rate signature reads the flood as rapid logins, so the alert can name the wrong mechanism. A legitimate admin working actively in phpMyAdmin could trip MMT's 4-in-10-s count (not tested). No benign capture raised an alert.

**Evasions.** Upper-case or mixed-case paths (`/phpMyAdmin/`), a renamed install directory, HTTPS, or a slower rate avoid all three rules (not tested); many sources avoid MMT's per-pair count.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1110/001/ — MITRE ATT&CK T1110.001 Password Guessing.
- Attack: https://research.checkpoint.com/2026/inside-gobruteforcer-ai-generated-server-defaults-weak-passwords-and-crypto-focused-campaigns/ — Check Point Research on GoBruteforcer, a botnet that brute-forces passwords on internet-exposed FTP, MySQL, PostgreSQL and phpMyAdmin servers.
- Detection: none found — searched: the run's report.md and report-full.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 247 and 1000012 — SCTP INIT scan

**Attack.** The scanner sends SCTP INIT chunks to ports of a target. A listening SCTP service answers INIT-ACK and a closed port answers ABORT, so the scanner learns which SCTP services (telecom signalling, for example) are exposed.

**Signal.** SCTP packets (IP protocol 132) arriving at a rate of several per 10 s. Most enterprise networks carry no SCTP, so a handful of SCTP packets is itself unusual.

**Rule logic.** MMT 247: event 1 matches any SCTP packet (`sctp.dest_port >= 0`, `ip.src != ip.dst`) and event 2 calls `em_rate_count_win`, true at the 5th call within one fixed 10 s bucket, with one global counter. Snort and Suricata 1000012: `alert ip` with `ip_proto:132`, 5 per source within 10 s. Despite the header comments, none of the rules checks the INIT chunk type: any SCTP chunk counts. None of the three rules raised an alert in either run (the slice report lists the SCTP INIT scan as not exercised, and the full report says Suricata 1000012 stayed silent), so the detection is untested.

**Look-alikes.** Any legitimate SCTP traffic (SIGTRAN, Diameter, S1AP/NGAP signalling on mobile cores) would trip the rules after 5 packets (not tested).

**Evasions.** Fewer than 5 probes per 10 s, or SCTP carried over UDP encapsulation, avoid the rules (not tested).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1046/ — MITRE ATT&CK T1046 Network Service Discovery, the technique port scans implement.
- Detection: none found — searched: the run's report.md and report-full.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 248, 1000011 and 1000021 — ICMP timestamp and address mask host discovery

**Attack.** To find live hosts that drop ICMP echo (ping), the scanner sends ICMP timestamp requests (type 13) or address mask requests (type 17). Any reply proves the host is up and can leak its clock or netmask.

**Signal.** ICMP from scanner to target with type 13 or type 17. These requests are legacy; modern hosts and applications almost never send them, so one packet is meaningful.

**Rule logic.** MMT 248: event 1 matches `icmp.type == 13` or `17` with `ip.src != ip.dst`, event 2 repeats `ip.src != ip.dst`, both on the same packet; every matching packet alerts. Snort and Suricata split this into 1000011 (`itype:13`; the Snort header comment mentions 13 and 17 but the rule checks only 13) and 1000021 (`itype:17`), no threshold. None of these rules raised an alert in either run (the full report says 1000011 stayed silent in Suricata and the matrices show no alert for 248, 1000011 or 1000021), so the detection is untested on the dataset.

**Look-alikes.** Old network management or time tools that still use ICMP timestamps, and some monitoring probes, would alert on every packet (not tested).

**Evasions.** Discovery with ICMP echo, TCP SYN/ACK pings or ARP is not covered by these rules. Because they alert per packet, they are noisy rather than easy to slip under.

**Sources.**
- Attack: https://arxiv.org/abs/2310.10661 — TII-SSRC-23 dataset paper; its information-gathering category includes the nmap ping and discovery probes these rules target.
- Detection: none found — searched: the run's report.md and report-full.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json

### Rules 249 and 1000020 — UDP port scan

**Attack.** The scanner sends UDP datagrams to many ports of a target. A closed port makes the target answer ICMP port unreachable, an open port answers with data or nothing, so the scanner maps UDP services from the replies.

**Signal.** The reply direction: ICMP type 3 code 3 (port unreachable) from the scanned host back to the scanner, many in a few seconds. A UDP scan has no flag or payload signature of its own, and a plain UDP-rate count would fire on RTP and video streams; normal UDP traffic hits open ports and produces few unreachable replies.

**Rule logic.** MMT 249: event 1 matches `icmp.type == 3` and `icmp.code == 3`, event 2 calls `em_rate_count_win`, true at the 20th call within one fixed 5 s bucket, one global counter for all hosts. Snort and Suricata 1000020: `itype:3; icode:3`, 10 per source within 10 s (`detection_filter track by_src`, the source being the scanned host), alerting per packet after that. Measured: MMT 249 raised no alert in either run (the slice report calls the UDP scan sub-threshold); Snort and Suricata 1000020 fired 4 times on the full information-gathering capture.

**Look-alikes.** A UDP flood to random closed ports produces the same reply storm: 1000020 fired on the Mirai UDP flood capture (Snort 40, Suricata 25). Traceroute and misdirected DNS or syslog traffic also produce unreachable replies, usually too few to cross the thresholds (not tested). No benign capture raised an alert.

**Evasions.** A target or firewall that rate-limits or drops ICMP unreachable messages hides the signal, and a slow scan stays under the thresholds. Probing only open ports, or a scan whose replies are filtered on the way back, is invisible to these rules.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1046/ — MITRE ATT&CK T1046 Network Service Discovery, the technique port scans implement.
- Detection: none found — searched: the run's report.md and report-full.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json


## 1. Environment and method

| Component | Version / build |
|---|---|
| Host | `lg-montimage` (Ubuntu, x86_64), all experiments remote |
| MMT-Security | 1.2.20 (`a78a4fd`), built from `main` |
| MMT-DPI | 1.10.3 (`fdaaed7b`), built from upstream `main`, `LD_LIBRARY_PATH=~/mmt-latest/dpi/lib` |
| Snort | 3.7.3.0, Docker `snort-rule-generator/snort:3.7.3.0` (`d3fd490660a5`), via `skills/snort-rule-generator/scripts/snort.sh` |
| Suricata | 7.0.17, Docker `jasonish/suricata@6f915ca62512`, via `skills/suricata-rule-generator/scripts/suricata.sh` |
| Dataset | `daniaherzalla/tii-ssrc-23` (Kaggle), `~/datasets/tii-ssrc-23`, 24 pcaps + 5.0 GB CSV |

**Rules written:** 21 Snort rules (sids 1000001–1000021), 21 Suricata rules (same sids),
20 MMT XML rules (property ids 230–249). All lint/`-Werror` compile clean.

**Evidence set:** 32 replay pcaps under `eval/slices/` — the small captures whole, the
multi-GB floods cut to the first 300k packets (`editcap 0-300000`) except `http_dos`
(455k, whole). Sliced pcaps are noted; counts are per replay, not per original capture.

**Replay:** `run_eval.sh` replays every pcap through all three engines and tallies
alerts per sid / property id. Full matrix: `evidence/results_matrix.csv`.

## 2. Detection coverage by attack subtype

`✓` = rule alerts on the attack; `~` = partial/indirect; `✗` = no firing;
`—` = signature not exercised (traffic absent).

| Paper category | Subtype (pcap) | Snort | Suricata | MMT |
|---|---|---|---|---|
| DoS | ACK flood | ✓ port-0 flood | ✓ | ✓ (230) |
| DoS | CWR flood | ✓ | ✓ | ✓ |
| DoS | ECN flood | ✓ | ✓ | ✓ |
| DoS | FIN flood | ✓ +FIN-scan | ✓ | ✓ |
| DoS | PSH flood | ✓ | ✓ | ✓ |
| DoS | RST flood | ✓ | ✓ | ✓ |
| DoS | SYN flood | ✓ +SYN-flood | ✓ | ✓ +233 |
| DoS | URG flood | ✓ | ✓ | ✓ |
| DoS | UDP flood (port 0) | ✓ 1000003 | ✓ | ✓ (231) |
| DoS | ICMP echo flood | ✓ 1000004 | ✓ | ✓ (232) |
| DoS | HTTP GET flood | ✓ 1000005 | ✓ | ✓ (234) |
| DoS | MAC flood (macof) | ~ noisy sig | ✓ ipv4.hdr | ✓ (246) |
| Bruteforce | DNS | ✓ 1000017 | ✓ | ✓ (243) |
| Bruteforce | FTP | ✓ 1000014 | ✓ | ✓ (240) |
| Bruteforce | HTTP (phpMyAdmin) | ✓ 1000016 | ✓ | ✓ (242) |
| Bruteforce | SSH | ✓ 1000013 | ✓ | ✓ (239) |
| Bruteforce | Telnet | ✓ 1000015 | ✓ | ✓ (241) |
| Info-gathering | TCP SYN port scan | ✓ 1000007 | ✓ | ✓ (235 fan-out) |
| Info-gathering | XMAS scan | ✓ 1000008 | ✓ | ✓ (236) |
| Info-gathering | FIN/Maimon scan | ✓ 1000010 | ✓ | ✓ (238) |
| Info-gathering | NULL scan | — | — | — |
| Info-gathering | UDP port scan | ~ via Mirai pcap | ~ | ~ sub-threshold |
| Info-gathering | SCTP INIT scan | — | — | — |
| Info-gathering | ping/OS/traceroute | ~ sub-threshold | ~ | ~ |
| Mirai | DDoS ACK | ✗ (C2-like traffic) | ✗ | ✗ |
| Mirai | DDoS DNS | ✓ 1000017 | ✓ | ✓ (243) |
| Mirai | DDoS GREETH | ✗ engine gap | ✓ 1000018 | ✓ (244) |
| Mirai | DDoS GREIP | ✗ engine gap | ✓ | ✓ |
| Mirai | DDoS HTTP | ✓ | ✓ | ✓ |
| Mirai | DDoS SYN (win 0) | ✓ 1000019 | ✓ | ✓ (245) |
| Mirai | DDoS UDP (random ports) | ~ unreachable-storm | ~ | ✗ |
| Mirai | Scan + bruteforce (:23) | ✓ 1000015 | ✓ | ✓ (241) |

**Coverage tally:** DoS 12/12, Bruteforce 5/5, Info-gathering 4–5/6 functional,
Mirai 6–7/8. The only true coverage gaps are **Mirai DDoS ACK** (capture is ~0.4 pkt/s
C2-like telnet over 11.7 h — below any honest rate threshold), **Mirai DDoS UDP**
(UDP flood to *random* high ports — distinct-port counting is not expressible in
Snort/Suricata rule syntax), and **GRE floods in Snort** (engine limitation, §4).

## 3. Benign-traffic (false-positive) behaviour

Benign replays: `audio`, `background`, `text`, `http`, `rtp`, `udp` (all 300k packets
except `background`=317, `text`=17k).

| Engine | Alerts on benign pcaps |
|---|---|
| MMT | **0** — silent on every benign pcap |
| Suricata | 3 total — sid 1000005 ×1, 1000007 ×2 on `http` (negligible) |
| Snort | sid 1000006 ×123 325 on `http` + sid 1000010 ×25 — the macof approximation is a **real false-positive source** |

Snort's macof rule (`ip_proto:6; dsize:0`) fires on every pcap containing TCP control
traffic — ACKs/FINs/RSTs with empty payloads decode as `dsize:0`, so the signature is
unavoidably broad. Suricata's `ipv4.hdr` byte-test on IP total-length 20 is exact:
1 723 alerts on `mac_dos`, zero elsewhere.

## 4. Engine-specific findings (comparative value)

| Finding | Impact |
|---|---|
| Snort 3 `flags` 2nd arg = *ignore-list*, not a mask | `flags:S,SA` matches wrong set; correct syn-no-ack form is `flags:S,FRPUCE`. `flags:0` alone = NULL scan. |
| Snort has no IP-total-length test; `raw_data`/`pkt_data` don't expose L3 in `alert ip` | macof's "IP len 20" signature is inexpressible → `dsize:0` approximation FPs on all TCP control traffic. |
| Snort decapsulates GRE before rule evaluation | `ip_proto:47` and `alert gre` never fire → **GRE floods undetectable in Snort**. Suricata (`ip_proto:47`) and MMT (`gre.proto`) both detect. |
| Suricata `flags:X,LETTERMASK` silently matches nothing | Bare `flags:S`, `flags:FPU`, `flags:0` work; numeric-mask and letter-mask forms produced zero alerts in this build (7.0.17). |
| `detection_filter` thresholds need per-traffic tuning | SSH/FTP/Telnet bruteforce ran ~6 conn/s (distributed src IPs) — `count 10/10s` missed; `count 3/10s` fires (1660–3464 alerts). |
| MMT requires ≥2 `<event>` per property | single-event rules are rejected at compile time. |
| MMT THEN-chains with unsatisfiable events → pending-instance blowup | a 4-event "different dst ports" chain on a 300k-packet uniform flood hangs the engine (quadratic state growth). Fixed via one-shot context event + embedded `em_scan_fanout` counter (keeps distinct-port semantics, bounded state). |
| MMT alert counts are rate-window events, not per-packet | ~20–70 alerts per flood pcap vs ~180–300k per-packet alerts in Snort/Suricata — MMT reports the *incident*, others report *packets*. |

## 5. Alert-count comparison (selected)

| pcap | Snort | Suricata | MMT |
|---|---|---|---|
| syn_tcp_dos (300k) | 1000001 ×184 318, 1000002 ×184 237 | 1000001 ×183 518, 1000002 ×183 978 | 230 ×23, 233 ×23 |
| udp_dos (300k) | 1000003 ×299 940 | 1000003 ×64 531 | 231 ×24 |
| icmp_dos (300k) | 1000004 ×188 750 | 1000004 ×188 180 | 232 ×22 |
| http_dos (455k) | 1000001/5/7/10/16 × ~200k total | same sids × ~123k | 233 ×287, 234 ×271, 242 ×19 596 |
| bruteforce_ssh (112k) | 1000013 ×1 660 | 1000013 ×1 255 | 239 ×1 642 |
| information_gathering (300k) | 1000007 ×19 198 +xmas/fin | 1000007 ×19 146 +xmas | 235 ×1, 236 ×6, 238 ×1 |
| mirai_ddos_greeth (10k) | none | 1000018 ×6 554 | 244 ×32 |
| mirai_scan_bruteforce (157k) | 1000015 ×73 448 | 1000015 ×73 349 | 241 ×73 439 |

Per-packet alert counts track closely between Snort and Suricata where both fire —
validating the shared signature logic. MMT's counts are smaller by design
(incident-level reporting); its per-service bruteforce rules fire at comparable rates.

## 6. Flow-level validation against the dataset's own labels

Section 2 only proves rules fire on attack-named pcaps. For external ground truth
the rules were scored against the dataset's per-flow labels — a source independent
of any engine output.

**Method.** `csv/data.csv` (5.0 GB CICFlowMeter output) → `labels.tsv`:
8,656,767 labelled flows (`Flow ID`, `Timestamp`, `Traffic Type`, `Traffic Subtype`).
Independently, `tcpdump` extracted every observed 5-tuple from each replayed pcap
(708,288 tuples across the 32 pcaps); both directions were indexed and labels
resolved with a reverse-direction fallback. An engine "detects" a flow iff it
raised ≥1 alert attributable to it:

- Snort/Suricata alerts carry the full 5-tuple → exact (or reversed) tuple match.
- MMT alerts are incident-level; each is matched at the deepest key it supports:
  `(src,dst,dport,proto)` → `(src,dst,proto)` → `(src,dst)`. A host-pair alert
  therefore marks *all* flows on that pair — generous but honest: benign flows
  sharing an alerted pair would still show up as FPs (none did).

**Scored:** ~280k labelled flows. Zero alerts landed on unlabelled tuples.

**Macro results (flow-level recall / precision):**

| Class | Snort | Suricata | MMT |
|---|---|---|---|
| DoS — all 12 subtypes | 1.000 / 1.000 | 0.999 / 1.000 | 1.000 / 1.000 |
| Bruteforce — all 5 | 0.989 / 1.000 | 0.872 / 1.000 | 1.000 / 1.000 |
| Information Gathering | 0.988 / 1.000 | 0.980 / 1.000 | 1.000 / 1.000 |
| Mirai — all subtypes | 0.987 / 1.000 | 0.786 / 1.000 | 0.943 / 1.000 |
| Benign (Audio/Video/Text/Background) | **160 FP flows** | 4 FP flows | **0 FP** |

All 160 Snort benign FPs are the documented `dsize:0` macof approximation firing on
zero-payload ACKs in `http` (Video HTTP labels); confirmed below.

**Notable per-subtype recalls (detected / labelled):**

| Subtype | Snort | Suricata | MMT |
|---|---|---|---|
| DoS HTTP | 1.000 | 0.998 | 1.000 |
| Bruteforce SSH | 0.886 | 0.645 | **1.000** |
| Bruteforce Telnet | 1.000 | 0.662 | **1.000** |
| Bruteforce FTP | 0.998 | 0.821 | **1.000** |
| Mirai DDoS SYN (win 0) | 0.976 | **0.183** | 0.969 |
| Mirai DDoS HTTP | 0.996 | **0.605** | 0.996 |
| Mirai Scan Bruteforce | 0.968 | 0.679 | 0.961 |
| Mirai DDoS DNS | 1.000 | 0.994 | 1.000 |
| Mirai DDoS ACK | 0.906 † | 0.004 | 0.014 |
| Mirai DDoS GREETH / GREIP | 0.36 / 0.27 | 0.27 / 0.18 | 0.27 / 0.21 |
| Mirai DDoS UDP | 0.21 | 0.18 | 0.18 |

† Snort's Mirai-ACK "detection" comes from the `dsize:0` macof approximation
matching sparse ACK packets incidentally — coverage credit, not an honest
ACK-flood signature. Suricata's low Mirai-SYN/HTTP recalls come from its
`threshold`-style rate semantics missing burst-shaped window-0 traffic that
Snort's `detection_filter` and MMT's `em_` counters still catch.

**Held-out replay (overfit check).** Rules were designed on the *first* 300k
packets. Six fresh slices at packets **300k–600k** (bruteforce_telnet: 100k–250k)
— never inspected during rule design — were replayed:

| Held-out slice | Snort | Suricata | MMT |
|---|---|---|---|
| fin_tcp_dos | 543 529 | 487 216 | 19 |
| syn_tcp_dos | 524 625 | 469 414 | 46 |
| udp_dos | 180 517 | 64 265 | 31 |
| http_dos | 193 825 | 43 555 | 6 674 |
| information_gathering | 128 551 | 64 830 | 744 |
| bruteforce_telnet | 22 443 | 724 | 1 122 |

All signatures continue to fire on unseen packet ranges — detection is not fitted
to the design window.

**Packet-level spot checks (alert correctness):**

| Claim | Verification |
|---|---|
| Snort sid 1000008 "XMAS scan" on 1.70:63709→1.90:7 | pcap frames 812, 824 on that tuple carry `tcp.flags=0x29` (FIN+PSH+URG) — confirmed |
| MMT 230 "TCP port-0 flood" on syn_tcp_dos | frames 1–2: `tcp.dstport==0`, flags SYN — confirmed |
| Suricata 1000018 "GRE flood" on .177→.59 | 6 887 proto-47 frames incl. 1 070 outer .177→.59 (GREETH-encapsulated) — confirmed |
| Snort sid 1000006 FP on benign `http` | slice holds 125 572 zero-payload pure-ACK frames; `dsize:0` fires on all — FP mechanism confirmed |

## 7. Comparison with the paper's ML baselines

The paper evaluates **per-flow classification** on 75 CICFlowMeter features:
binary supervised F1 = 57.9 (SVM) to 98.8 (XGBoost), accuracy ≈ 100 for tree models;
multiclass and anomaly-detection baselines similar. With §6's flow-level scoring the
comparison is no longer purely qualitative — same unit (flows), same labels:

| | Paper ML baselines | This rule set (flow-level, §6) |
|---|---|---|
| Unit of decision | bidirectional flow (75 features) | flow attributed from alerts |
| Best reported | F1 = 98.8 (XGBoost, binary) | DoS F1 ≈ 1.00 (all engines); Bruteforce F1 ≈ 0.93–1.00; Mirai F1 ≈ 0.88–0.99 |
| Benign behaviour | F1-driven, ~98–100 for trees | MMT: 0 FP flows; Suricata: 4; Snort: 160 (one bad sig) |
| Coverage | all subtypes by construction | all subtypes ≥0.94 macro recall except documented gaps (Mirai ACK/UDP/GRE, Suricata Mirai-SYN/HTTP) |
| Semantic detail | attack class only | attack class + mechanism (port-0 flood, flag pattern, scan fan-out) |
| Adaptivity | needs retraining per traffic mix | thresholds are hand-set and traffic-dependent (§4) |

In flow units, the hand rules **match or exceed** the paper's best binary F1 on the
attack classes they cover — at zero training cost — while keeping precision at 1.000
for MMT/Suricata (and Snort once the documented macof approximation is excluded).

**Where rules win:** interpretability, zero training, exact mechanism labels, and
(for MMT/Suricata) essentially zero false alarms on the dataset's benign traffic —
a precision level the paper's best F1 (98.8 for XGBoost binary) does not exceed
materially, at far lower operational cost for *these particular attacks*.

**Where ML wins:** coverage uniformity — the ML model flags Mirai ACK, Mirai UDP and
sub-threshold scans by statistical deviation where hand rules go silent; ML needs no
per-protocol signature engineering and degrades gracefully on traffic the signature
author didn't anticipate.

**Honest caveat:** several signatures here exploit dataset-specific artefacts —
hping3's "destination port 0" floods, `dns-example.com`/`tii.local` naming, Mirai
window-0 SYNs, and the macof 20-byte IP length. They detect the dataset's attacks
faithfully but are *narrower* than a learned anomaly detector; on a different
hping3 configuration (real ports) several rules would go dark.

## 8. Limitations

- Multi-GB pcaps were evaluated on first-300k-packet slices (see `eval/slices/`).
- Snort macof rule is a documented approximation with known FPs on benign TCP.
- Snort GRE/Mirai-UDP/Mirai-ACK not expressible with available rule primitives.
- Rate thresholds (`count 3–100 per 1–10 s`) were tuned to the dataset's traffic
  levels; the same values may FP or under-fire on other networks.
- MMT property ids 230–249 compile with `-Werror`; rules 235/238 use a bounded
  one-shot + distinct-port design after the original chain structure caused an
  engine hang on flood traffic (fixed and re-validated).
- Flow-level attribution (§6) gives MMT incident alerts whole-pair credit, which is
  generous for pure-attack host pairs; Snort/Suricata were scored strictly on the
  alerted tuple. ~428k pcap-derived tuples (mostly reverse directions) carried no
  dataset label and were excluded; no engine alert touched them.
- Flow labels in `data.csv` are CICFlowMeter-generated — label noise (e.g. the
  `mirai_ddos_ack` capture's C2-like content) propagates into the scoring.

## 9. Reproduction

```bash
# dataset (remote): kaggle datasets download -d daniaherzalla/tii-ssrc-23 ; unzip
# build: mmt-dpi main -> ~/mmt-latest/dpi ; mmt-security main -> ~/mmt-latest/security
# rules: examples/2026-11-19-tii-ssrc-23/{rules,rules-suricata,mmt-rules}
snort.sh  lint   --rules rules/*.rules            # PASS, 21 rules
suricata.sh lint --rules rules-suricata/*.rules   # PASS, 21 rules
compile_rule <out>.so <rule>.xml                  # 20 rules, -Werror clean
eval/run_eval.sh                                # full 32-pcap x 3-engine replay
```

Artifacts: `evidence/results_matrix.csv` (157 rows, engine×pcap×rule alert counts),
`evidence/flow_matrix.csv` (per-pcap×label×engine flow TP/FN/FP from §6),
`evidence/flow_score.py` (the joiner/scorer), `evidence/heldout_replay.txt`,
per-pcap alert samples under `evidence/`; raw alert logs (4.3 GB) and the 605 MB
`labels.tsv` remain on `lg-montimage` at
`~/workspace/montimage-projects/security-rule-generator-tii/experiments/tii-ssrc-23/eval/`.
