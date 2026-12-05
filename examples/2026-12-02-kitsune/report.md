# Kitsune Network Attack dataset (NDSS 2018): SecRuleGen rules vs the paper's Suricata/ET baseline

Issue [#89](https://github.com/montimage-projects/security-rule-generator/issues/89). Rules for
**mmt-security**, **Snort 3** and **Suricata 7**, written by the three generator skills from the attack
descriptions alone, replayed on the 9 Kitsune captures and scored per packet against the dataset's own
labels. They are compared with the paper's Suricata + Emerging Threats baseline (Mirsky et al., NDSS 2018,
Fig. 9), with Kitsune's own AUC, and with a re-run of today's ET Open on the same captures.

**Result: PARTIAL.** Rules exist for 8 of the 9 attacks (MMT) and 6 of 9 (Snort, Suricata). On the 9
execute parts, our Snort rules reach a binary AUC of **0.999 on OS Scan** and **1.000 on SSDP Flood**, where
the paper's Suricata+ET scored 0.50001 on both and Kitsune scored 0.948 and 0.99984. Our Suricata rules match
SSDP Flood (1.000) but not OS Scan. MMT reaches **0.862 on Video Injection** (Kitsune 0.854). On the other
attacks every signature engine, ours and ET, stays at or below 0.52, with one exception: MMT on Active
Wiretap reaches 0.704 under pair attribution (0.523 strict), because rule 256 loosely overlaps the relayed
RTP stream; it is a loose rule, not a wiretap detector (section 4.3). On one attack the paper's Suricata+ET is
ahead of every engine here: SSL Renegotiation, 0.73159 against at most 0.500 for ours. Section 5 shows why: for SYN DoS,
Fuzzing, ARP MitM and Mirai the packets labelled malicious are not the packets a signature for the named attack
looks at.

## How the attack works and how the rule detects it (added on 2026-12-02, after the replays)

_Added for the attack-signal check (#62, #51) after the replays: written from the rule files, `rulegen/*.md` and this report, with sources and ATT&CK/CVE ids limited to those the rule writers had already recorded in this bundle, without a new web search. The rules' comment headers (Attack, Signal, Sources, References) were completed at the same time; no rule logic, threshold or sid changed, so the rules replayed are the rules shipped. The two combined replay files moved from `rules/kitsune.rules` and `rules-suricata/kitsune.rules` to `evidence/replay/snort.rules` and `evidence/replay/suricata.rules`, unchanged apart from the same header edits._

What each rule scored on the Kitsune captures is in section 4; the lab counts quoted below are from the writers' crafted or cyberlab traces (`rulegen/*.md`), not from Kitsune.

### Rules 254, 1000001, 1000011, 1000012, 1000016 and 1000021 — OS Scan (nmap -O)

**Attack.** nmap `-O` first runs a SYN port scan to find an open and a closed port on each target, then sends about 16 crafted TCP, UDP and ICMP probes (SEQ, ECN, T2–T7, IE, U1) and compares the target's replies with its fingerprint database to name the operating system.

**Signal.** TCP and ICMP, scanner to target. The OS probes carry header values no real stack sends: T3 sets SYN+FIN+PSH+URG (window 256), the ECN probe sets SYN+ECE+CWR with window 3 and urgent pointer 0xF7F5 without URG, IE is an ICMP echo request with code 9, and T5, T7 and the SEQ SYNs use fixed windows (31337, 65535, 1, 63, 4, 16). The port-scan phase is visible only as a rate: hundreds of SYNs per second from one source, where a browser or DVR opens fewer than ten.

**Rule logic.** MMT 254: two different probes (`em_nmap_osprobe` on `tcp.flags` and `tcp.window`, different windows) from the same source to the same destination within 5 s. Snort 1000001 (`flags:SFPU`), 1000011 (`flags:SEC; window:3`) and 1000012 (`itype:8; icode:9`) alert on one probe each, with no threshold; Snort 1000016 counts SYNs (ACK/FIN/RST/PSH/URG clear) with `detection_filter:track by_src, count 20, seconds 2`. Suricata 1000001 (`flags:FSPU,CE`) and 1000021 (`flags:SEC; window:3` plus `byte_test` of the urgent pointer) match one probe each.

**Look-alikes.** An RFC 3168 ECN-setup SYN carries a real window and no urgent pointer, so the ECN rules leave it alone; none of the writers' benign traces (HTTP browsing, ECN SYN, pings) raised an alert. The rate rule 1000016 also fires on any single-source SYN flood (it overlaps Snort 1000007) and on a busy client that opens 20 connections in 2 s. On Kitsune, Snort's OS Scan score comes mostly from 1000016 and 1000007; the probe rules fired once each (section 4.2).

**Evasions.** A scan without `-O` (port or version scan only) never sends the probes, so 254, 1000001, 1000011, 1000012, 1000021 stay silent; only Snort 1000016 sees the SYN sweep, and a scan slower than 10 SYNs per second evades it. Probes above the 200-byte snap (U1) are invisible. MMT 254 leaves out the NULL-flag T2 probe, and a tool with other probe windows misses 254.

**Sources.**
- Attack: https://nmap.org/book/osdetect-methods.html — the OS-detection probe set (T1–T7, ECN, SEQ, IE) and their flags and windows
- Detection: none found — searched: the rule writers' research (`rulegen/mmt.md`, `rulegen/snort.md`, `rulegen/suricata.md`); https://github.com/nmap/nmap/blob/master/osscan2.cc gives the exact probe values the rules match

**References.**
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CVE: none found — searched: this bundle's rule files and rulegen notes (a generic flood, scan or password guess exploits no vulnerability)

### Rules 255 and 1000002 (Snort, Suricata) — Fuzzing (SFuzz on the camera web server)

**Attack.** SFuzz (Simple Fuzzer) replays HTTP request templates against the cameras' web server and CGIs, one request per connection, with its FUZZ marker replaced by long character runs, printf format strings (%n, %s, %x), high bytes, traversal strings and junk literals such as AREALLYBADSTRING, hoping to crash the server.

**Signal.** TCP, client to server, a segment that starts with an HTTP method and whose request line breaks HTTP syntax: a percent sign not followed by two hex digits, a control or non-ASCII byte, a run of 48 identical characters, a traversal, the literal AREALLYBADSTRING, or a malformed version. Browsers, the DVR and camera apps percent-encode URIs and send well-formed request lines, so these tokens do not occur in normal camera traffic.

**Rule logic.** MMT 255: `em_http_fuzz` scans the first 146 bytes of `tcp.p_payload` after an allowlisted HTTP method and one space and returns 1 on any of the malformations above; no threshold. Snort 1000002: TCP to `$HTTP_PORTS`, `flow:to_server`, a `pcre` anchored on the method that looks within the next 120 bytes for a printf conversion, a lone percent with one hex digit, AREALLYBADSTRING, 48 A, a raw 0x99/0xCB/0xCD byte or ../etc. Suricata 1000002: `alert http`, `http.request_line`, a `pcre` for a malformed percent escape, AREALLYBADSTRING or ../../.

**Look-alikes.** Valid escapes such as %20s or %08x are legal URL encoding and are not flagged by the Snort and Suricata rules. MMT 255 accepts RTSP and SIP version tokens because they share OPTIONS, after a first version alerted on RTSP; the writers' benign traces (camera CGI requests with escapes, an RTSP session, an FTP login) raised no alert.

**Evasions.** Fuzz cases that stay syntactically valid HTTP (null, -1, valid escapes) are missed. Requests longer than the 200-byte snap are discarded by Snort and Suricata, so only short cases are visible. Fuzzing on a non-HTTP port is missed by all three, which is what the Kitsune capture holds: its labelled fuzzing traffic is UDP to port 51002 (section 5).

**Sources.**
- Attack: https://github.com/orgcandman/Simple-Fuzzer — SFuzz and its sample HTTP scripts and fuzz-string lists (basic.http, basic-fuzz-strings.list)
- Detection: none found — searched: the rule writers' research (`rulegen/*.md`); https://www.rfc-editor.org/rfc/rfc3986#section-2.1 defines the percent-encoding the rules test

**References.** The Snort writer recorded T1595.002; the MMT and Suricata writers found no fitting technique.
- ATT&CK: T1595.002 https://attack.mitre.org/techniques/T1595/002/ — Active Scanning: Vulnerability Scanning
- CVE: none found — searched: this bundle's rule files and rulegen notes (generic fuzzing, no product CVE)

### Rule 256 — Video Injection (Video Jack)

**Attack.** From a man-in-the-middle position, Video Jack (VideoJak) learns the RTP port, sequence numbers and timestamps of a camera's live stream and sends a recorded clip to the DVR over the same RTP flow, with rewritten sequence numbers and timestamps, so the DVR shows the attacker's video.

**Signal.** RTP over UDP, camera to DVR, one flow whose header continuity breaks at least 10 times in a second: the SSRC changes, or the sequence number repeats, goes back by more than 3 or jumps forward by more than 1000. One RTP sender increments the sequence number by one per packet and keeps its SSRC (RFC 3550), so a second sender on the same flow interleaves two counters.

**Rule logic.** MMT 256: `em_rtp_inject` keeps per-flow state (addresses and ports) in a fixed table, counts discontinuities from `rtp.ssrc` and `rtp.seqnb` in one-second windows of `meta.utime`, and alerts once per flow and second at the 10th. Snort and Suricata have no rule: they cannot compare fields across packets, and RTP video frames exceed the 200-byte snap (section 3).

**Look-alikes.** Loss and reordering give one or two breaks per second, and a sequence wrap at 65535 is handled, so the writer's benign streams stayed silent. On Kitsune the rule is loose: it fired 1,006 times on a benign UDP flow in the SSL Renegotiation capture and on the relayed RTP stream in Active Wiretap (section 4.3).

**Evasions.** An injector that drops the live packets and continues the counters seamlessly changes nothing in the RTP headers. RTP interleaved in RTSP over TCP exposes no `rtp.*` attributes, so the rule cannot fire there.

**Sources.**
- Attack: https://videojak.sourceforge.net/ — VideoJak's method: learn the RTP stream, rewrite and inject a recorded clip
- Detection: none found — searched: the rule writers' research (`rulegen/mmt.md`); https://www.rfc-editor.org/rfc/rfc3550#section-5.1 defines the sequence number and SSRC the rule tracks

**References.**
- ATT&CK: T1565.002 https://attack.mitre.org/techniques/T1565/002/ — Data Manipulation: Transmitted Data Manipulation; T1557 https://attack.mitre.org/techniques/T1557/ — Adversary-in-the-Middle
- CVE: none found — searched: this bundle's rule files and rulegen notes (VideoJak abuses RTP's lack of authentication, not a product flaw)

### Rule 257 — ARP MitM (ettercap)

**Attack.** ettercap (`-M arp`) poisons the ARP caches of a camera and the DVR by sending each of them forged ARP replies, at start-up and then every 10 s, that bind the other victim's IP address to the attacker's MAC address, so their traffic flows through the attacker.

**Signal.** ARP, two messages within 15 s where the same sender MAC claims two different sender IPs (the attacker answers for both victims), or the same sender IP is announced from two different MACs (the forged binding against the real owner). On a LAN each host has one MAC and one IP, and a binding changes only when hardware is replaced.

**Rule logic.** MMT 257: event 1 is an ARP request or reply with a sender IP other than 0.0.0.0 (`em_ip_set`, which skips RFC 5227 probes); event 2, within 15 s, is another one whose `arp.ar_sha` equals event 1's with a different `arp.ar_sip`, or the same `arp.ar_sip` with a different `arp.ar_sha`. Snort and Suricata rules cannot match ARP (section 3).

**Look-alikes.** A host with several IPs on one NIC, proxy-ARP routers and VRRP/HSRP failover produce the same pattern and are not told apart. The writer's benign trace (all-pairs ARP, a camera reboot with a probe and a gratuitous ARP) stayed silent; on Kitsune the rule fired 4 times in the benign part of Mirai (section 4.3).

**Evasions.** Poisoning only one direction with a MAC never seen with another IP, or spacing the forged replies more than 15 s apart, avoids the pairing.

**Sources.**
- Attack: https://raw.githubusercontent.com/Ettercap/ettercap/master/share/etter.conf.v4 — ettercap's ARP poisoning settings (warm-up 1 s, re-poisoning every 10 s, replies)
- Detection: https://attack.mitre.org/techniques/T1557/002/ — ATT&CK's detection notes: multiple IPs mapped to one MAC, inconsistent IP-to-MAC mappings

**References.**
- ATT&CK: T1557.002 https://attack.mitre.org/techniques/T1557/002/ — Adversary-in-the-Middle: ARP Cache Poisoning
- CVE: none found — searched: this bundle's rule files and rulegen notes (ARP has no authentication by design)

### Rules 259 and 1000006 (Snort, Suricata) — SSDP Flood (Saddam)

**Attack.** Saddam sends SSDP M-SEARCH requests with the DVR's address as spoofed source to UDP 1900 of every camera, and each camera answers the DVR with unicast SSDP responses, so the DVR is flooded by reflection.

**Signal.** UDP on port 1900. The response side is a stream of unicast datagrams from source port 1900 to one host, hundreds per second, where SSDP announcements go to the multicast group 239.255.255.250 and responses only follow a real search. The request side is a burst of unicast M-SEARCH requests from one (spoofed) source, where a control point sends a handful per discovery, MX seconds apart.

**Rule logic.** MMT 259: UDP from source port 1900 to a unicast destination (`em_ssdp_rate` skips multicast and .255), alerting once per destination and second at the 100th packet. Snort 1000006: UDP to port 1900 at an address other than 239.255.255.250, payload starting with M-SEARCH * HTTP/1.1 and holding ssdp:discover, `detection_filter:track by_src, count 20, seconds 1`. Suricata 1000006: UDP to port 1900, M-SEARCH * HTTP/1.1 in the first 19 bytes, the same 20 per second by source. The Snort and Suricata rules watch the requests because the camera responses exceed the 200-byte snap and are discarded.

**Look-alikes.** A large UPnP network answering one ssdp:all search can reach 100 responses in a second (MMT), and a tool that unicast-probes a whole subnet quickly would cross the request threshold (Snort, Suricata). On Kitsune no benign packet raised an alert from either request rule (section 4.3).

**Evasions.** A flood below the thresholds (fewer than 20 requests per second per source, or 100 responses per destination) is missed. A reflection driven by NOTIFY or unsolicited responses, with no spoofed requests, evades the Snort and Suricata rules.

**Sources.**
- Attack: https://github.com/OffensivePython/Saddam — Saddam's SSDP payload and its spoofed-source send to the reflectors
- Detection: https://attack.mitre.org/techniques/T1498/002/ — ATT&CK's detection notes: disproportionate traffic from reflector ports

**References.**
- ATT&CK: T1498.002 https://attack.mitre.org/techniques/T1498/002/ — Network Denial of Service: Reflection Amplification
- CVE: none found — searched: this bundle's rule files and rulegen notes (a generic flood, scan or password guess exploits no vulnerability)

### Rules 260 and 1000007 (Snort, Suricata) — SYN DoS (hping3)

**Attack.** hping3 `-S` floods a camera's web server with TCP SYN segments it builds itself, faster than the server can complete handshakes, filling its backlog of half-open connections.

**Signal.** TCP, client to server, SYN-only segments at 40 or more per second to one destination. hping3's SYNs carry a bare 20-byte TCP header (data offset 5) where every operating system adds at least MSS, and normal clients open a few connections per second.

**Rule logic.** MMT 260: `tcp.flags == 2` and `tcp.data_offset == 5`, counted per destination address and port by `em_syn_rate`, one alert per destination and second at the 40th. Snort 1000007: `flags:S,CE` with `detection_filter:track by_dst, count 40, seconds 1`, any port. Suricata 1000007: the same flags to camera web ports, a `byte_test` that the data offset is below 6 (no options), 40 per second by destination.

**Look-alikes.** A burst of real client connections carries TCP options, so MMT 260 and Suricata 1000007 ignore it (the Suricata writer's ablation trace showed the no-option test is what keeps it silent). Snort 1000007 has no option test, so an nmap SYN scan of one host also crosses it, as it did on Kitsune's OS Scan capture (section 4.2).

**Evasions.** A flood below 40 SYNs per second per destination, spread over many destinations, or (MMT, Suricata) SYNs with TCP options, is missed; Suricata 1000007 also misses web servers on ports outside its list.

**Sources.**
- Attack: https://www.rfc-editor.org/rfc/rfc4987 — RFC 4987, TCP SYN flooding attacks and common mitigations
- Detection: none found — searched: the rule writers' research (`rulegen/*.md`); the rate idea is reused from the TII-SSRC-23 bundle (rules 233 and 1000001)

**References.**
- ATT&CK: T1499.001 https://attack.mitre.org/techniques/T1499/001/ — Endpoint Denial of Service: OS Exhaustion Flood; T1498.001 https://attack.mitre.org/techniques/T1498/001/ — Network Denial of Service: Direct Network Flood
- CVE: none found — searched: this bundle's rule files and rulegen notes (a generic flood, scan or password guess exploits no vulnerability)

### Rules 261 and 1000008 (Snort, Suricata) — SSL Renegotiation (THC-SSL-DOS)

**Attack.** THC-SSL-DOS opens a TLS connection to the camera and calls SSL_renegotiate in a loop, so one TCP connection carries handshake after handshake and the server spends an RSA operation on each.

**Signal.** TCP, inside one connection, more TLS handshake activity than a session needs. A normal TLS 1.0–1.2 session sends two or three handshake records per side, then only application data; every renegotiation adds an encrypted ClientHello and an encrypted ChangeCipherSpec, whose record headers stay in clear. An encrypted ChangeCipherSpec (length 17–96 instead of 1) exists only inside a renegotiation.

**Rule logic.** MMT 261: `em_tls_reneg` counts segments that start with a handshake record header (0x16, version 0x03 0x00–0x03) per directed connection in 10 s buckets and alerts at the 6th. Snort 1000008: a ChangeCipherSpec record header (0x14 0x03) whose length field is 17–96, `detection_filter:track by_src, count 3, seconds 10`. Suricata 1000008 with its noalert helper 1000022: the helper adds 1 to the flowint `kit_tls_hs` for each client handshake record (`flow:to_server,established,no_stream`), and 1000008 alerts once more than 4 were counted in the connection.

**Look-alikes.** A benign session has one plaintext ChangeCipherSpec per handshake and no encrypted one, and the writers' benign TLS sessions stayed silent. A legitimate server-requested renegotiation, or many short records of an unusual stack, could cross the MMT and Suricata counts.

**Evasions.** THC-SSL-DOS's reconnect mode (`-r`, a fresh handshake per connection) is not covered by any of the three. With the 200-byte snap, a record behind other records in a segment longer than the snap is lost to Snort and Suricata; MMT counts only records that start a segment.

**Sources.**
- Attack: https://github.com/azet/thc-tls-dos — THC-SSL-DOS source: the SSL_renegotiate loop
- Detection: https://attack.mitre.org/techniques/T1499/002/ — ATT&CK's detection notes: high-frequency TLS renegotiation

**References.**
- ATT&CK: T1499.002 https://attack.mitre.org/techniques/T1499/002/ — Endpoint Denial of Service: Service Exhaustion Flood
- CVE: CVE-2011-1473 https://www.cve.org/CVERecord?id=CVE-2011-1473 — many TLS renegotiations within a single connection exhaust the server's CPU

### Rules 262, 263, 264, 1000009, 1000010 and 1000015 — Mirai

**Attack.** An infected device's scanner sends raw TCP SYNs to random IPv4 addresses on Telnet (port 23, 2323 for one probe in ten), about 160 per second. On a hit it logs in with its built-in table of default credentials, one user/password pair per connection, and after each password types enable, system, shell, sh and the probe /bin/busybox MIRAI to check it has a busybox shell.

**Signal.** TCP to 23 or 2323. The scan SYNs carry no options and a sequence number equal to the destination IPv4 address (a real stack picks a random one: 1 chance in 2^32). The login stage shows a burst of connections from one client to one device, failed-login replies (Login incorrect) every few seconds, Mirai-only passwords (xc3511, vizxv and others) and the string /bin/busybox MIRAI. Telnet is rare and a person opens one session and mistypes once or twice.

**Rule logic.** MMT 262: four SYN-only segments to 23/2323 from the same source to the same destination within 10 s. MMT 263 and Suricata 1000010: a SYN to 23/2323 whose sequence number equals `ip.dst` (`em_seq_is_dst`; Suricata `byte_extract` of the IPv4 destination and `byte_test` of the TCP sequence, plus no options). MMT 264: the first 146 payload bytes to 23/2323 contain /bin/busybox MIRAI or a Mirai-only password. Snort 1000009: replies from 23/2323 containing ncorrect, `detection_filter:track by_dst, count 3, seconds 60`. Snort 1000010: SYNs to 23/2323, 20 in 10 s by source (Snort cannot compare two header fields). Snort 1000015 and Suricata 1000009: /bin/busybox followed by an upper-case token, or /bin/busybox MIRAI, client to server, one packet.

**Look-alikes.** A client opening many short Telnet connections looks like a brute force to MMT 262 (31 alerts on the writer's scan benign trace) and Snort 1000010. Busybox applet names are lower case, so a person's /bin/busybox ls does not match 1000015. The sequence-number fingerprint and the Mirai-only strings raised no alert on the writers' benign traces; on Kitsune, Snort and Suricata stayed silent on benign packets (section 4.3).

**Evasions.** Variants that randomise the sequence number evade 263 and Suricata 1000010; variants with another credential table or busybox token (ECCHI) evade 264 and Suricata 1000009 (Snort 1000015 still matches an upper-case token). A slow scan evades the Snort rate, and a telnetd with another failure banner evades Snort 1000009. On Kitsune most labelled Mirai packets are ARP broadcasts, which no Telnet rule sees (section 5).

**Sources.**
- Attack: https://github.com/jgamblin/Mirai-Source-Code/blob/master/mirai/bot/scanner.c — Mirai's scanner: raw SYNs with seq = daddr, the credential table, the login state machine
- Detection: https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis — the Mirai botnet study (USENIX Security 2017), which the Snort writer cited for the Telnet scanning and brute force behaviour

**References.**
- ATT&CK: T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing; T1059.004 https://attack.mitre.org/techniques/T1059/004/ — Command and Scripting Interpreter: Unix Shell; T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery; T1595.001 https://attack.mitre.org/techniques/T1595/001/ — Active Scanning: Scanning IP Blocks
- CVE: none found — searched: this bundle's rule files and rulegen notes (a generic flood, scan or password guess exploits no vulnerability)

## 1. Setup

| Component | Version / source |
|---|---|
| Host | `lg-montimage` (Ubuntu, x86_64, 16 cores, 31 GB). Nothing ran on macOS |
| Dataset | UCI id 516, DOI [10.24432/C5D90Q](https://doi.org/10.24432/C5D90Q), `kitsune+network+attack+dataset.zip` (18,983,482,133 bytes, downloaded 2026-12-02). CC BY 4.0. Only the `*_pcap.*` and `*_labels.csv` files were extracted |
| MMT-Security | 1.2.20 (`a78a4fd`), the existing `~/workspace/montimage/mmt-security-tii` build used read-only; rules compiled into a separate run dir that loads only the 10 Kitsune rules |
| MMT-DPI | 1.10.3 (`fdaaed7b`), `LD_LIBRARY_PATH=~/mmt-latest/dpi/lib` |
| Snort | 3.7.3.0, Docker `snort-rule-generator/snort:3.7.3.0` (`d3fd490660a5`) via `skills/snort-rule-generator/scripts/snort.sh`, with `pkt_num eth_src eth_dst` added to the `alert_json` fields |
| Suricata | 7.0.17, Docker `jasonish/suricata@6f915ca62512` via `skills/suricata-rule-generator/scripts/suricata.sh` |
| ET Open | Suricata 7.0.17 ruleset, 53,116 enabled rules as shipped, 0 load failures (`evidence/et-open/`). Replayed with `HOME_NET=[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]` and `EXTERNAL_NET=any`, not ET's default `!$HOME_NET`: the whole testbed is RFC 1918, so with the default every `$EXTERNAL_NET -> $HOME_NET` rule could never fire. The same vars are used for every capture; the paper does not give its own |

The paper's ruleset was ET as of 2017-11-14 with 13,465 rules (paper ref. [40]). No copy of it was found:
the Wayback Machine holds no `emerging.rules.tar.gz` from Oct 2017 to Jan 2018, only directory listings and
md5 files. The re-run therefore uses current ET Open, which is about four times larger.

### 1.1 Captures and split

| Capture | Packets | Paper Table III | Attack packets (labels) | First attack packet | Split (first execute packet) | Split rule | Frames cut to 200 B (first 300k, `cut_frames.tsv`) |
|---|---|---|---|---|---|---|---|
| ARP MitM | 2,504,267 | 2,504,267 | 1,145,272 | 1,300,001 | 1,000,001 | first-1M-packets | 280,367 (93%) |
| Fuzzing | 2,244,139 | 2,244,139 | 432,783 | 1,300,006 | 1,000,001 | first-1M-packets | 272,290 (91%) |
| Mirai | 764,137 | 764,137 | 642,516 | 121,622 | 85,381 | time-52.0min | 1,199 (0.4%) |
| OS Scan | 1,697,851 | 1,697,851 | 65,700 | 1,314,659 | 1,000,001 | first-1M-packets | 241,206 (80%) |
| SSDP Flood | 4,077,266 | 4,077,266 | 1,439,604 | 2,613,443 | 1,000,001 | first-1M-packets | 175,524 (59%) |
| SSL Renegotiation | 2,207,571 | 6,084,492 | 92,652 | 1,320,012 | 1,000,001 | first-1M-packets | 169,198 (56%) |
| SYN DoS | 2,771,276 | 2,771,276 | 7,038 | 2,682,350 | 1,000,001 | first-1M-packets | 178,905 (60%) |
| Video Injection | 2,472,401 | 2,472,401 | 102,499 | 2,131,051 | 1,000,001 | first-1M-packets | 293,872 (98%) |
| Active Wiretap | 2,278,689 | 4,554,925 | 923,216 | 1,300,001 | 1,000,001 | first-1M-packets | 280,816 (94%) |


- **Packet counts.** Two published captures are smaller than the paper's Table III: Active Wiretap
  (2,278,689 vs 4,554,925) and SSL Renegotiation (2,207,571 vs 6,084,492). The label files match the pcaps
  one row per packet in all nine.
- **Split.** The eight surveillance captures train on packets 1–1,000,000 and are scored on the rest. Mirai
  is split at 52.0 minutes after its first packet (packet 85,381). Its first attack packet (121,622) falls
  in the execute part, so the fallback rule was not needed.
- **No attack packet is in any train part.** Every capture's first label=1 packet comes after its split. The
  train parts are benign only, so they could not have served to tune detection, and they were not used for
  that (section 2).

### 1.2 Pipeline

`evidence/scripts/` holds the harness, a parameterised copy of the TII-SSRC-23 scripts (`env.sh` sets the
paths). The TII bundle itself was not edited.

1. `prep.sh` and `split.py`: extract, run `capinfos`, count labels, fix the split (`captures.tsv`).
2. `pkt_table.sh`: one tshark row per packet (`frame.number`, time, MACs, IPs, proto, ports, ARP
   addresses). These tables stay on the remote host: 21 M rows.
3. `run_all.sh` and `run_one.sh`: every ruleset on every **full** capture, so flow state carries over the
   split. `alerts.py` stream-converts each raw alert log into a per-alert table (Snort `pkt_num`,
   Suricata `pcap_cnt`, MMT trace timestamp) plus the TII aggregates, then deletes the raw log.
4. `score.py` and `score_all.sh`: packet-level scoring of the execute parts (`scores.csv`,
   `detection.csv`).
5. `profile.py` and `posthoc.sh`: post-hoc look at the labelled packets, run after the scores were final
   (`attack_profile.tsv`, `posthoc.txt`). `posthoc.sh` also recounts the cut frames (`cut_frames.tsv`).

All 36 replays exited 0, and Snort and Suricata analysed every packet of every capture (`runs/*/*/status`).
Wall time for the whole matrix was about 4 minutes; MMT on Mirai was the slowest job at 230 s.

## 2. Fairness

- **Rules were written blind.** One subagent per engine ran its generator skill (`mmt-rule-generator`,
  `snort-rule-generator`, `suricata-rule-generator`) in unattended mode. Its inputs were the attack table
  from the issue, the testbed description in the paper, public tool sources, and lab traffic. Each was
  forbidden to open, list or replay anything under `~/datasets/kitsune`. Each confirms it did not
  (`rulegen/*.md`); the Snort writer notes it listed the parent work directory once, seeing only folder
  names.
- **Lab traffic, not Kitsune traffic.** MMT 254 (nmap `-O`), 260 (hping3) and 261 (openssl renegotiation)
  were proven on cyberlab captures. Everything else was tested on Scapy-crafted or Docker-lab pcaps labelled
  as such (`lab/`). All three writers applied the 200-byte snap to their test traces.
- **No rule changed after the first replay.** The rule files in this bundle are the ones replayed. My own
  look at the dataset before the replays was metadata only (packet counts, link type, label counts,
  first-attack index, share of cut frames). The content checks in section 5 came after scoring.
- **Train parts were not used.** They hold no attack packets (section 1.1). Alerts raised there are reported
  as benign-traffic false positives (section 4).

## 3. Rules

| Attack | MMT | Snort | Suricata | No-rule reason |
|---|---|---|---|---|
| OS Scan | 254 | 1000001, 1000011, 1000012 (nmap OS probes), 1000016 (SYN port scan) | 1000001, 1000021 | |
| Fuzzing | 255 | 1000002 | 1000002 | |
| Video Injection | 256 | — | — | Snort, Suricata: the signal is a cross-packet RTP sequence/SSRC break, and RTP frames exceed 200 B |
| ARP MitM | 257 | — | — | Snort 3 and Suricata 7 rules cannot match ARP (Snort's `arp_spoof` is an inspector config, not a rule) |
| Active Wiretap | — | — | — | All: a transparent L2 bridge changes only timing |
| SSDP Flood | 259 | 1000006 | 1000006 | |
| SYN DoS | 260 | 1000007 | 1000007 | |
| SSL Renegotiation | 261 | 1000008 | 1000008 (+ helper 1000022) | |
| Mirai | 262 (telnet brute force), 263 (scan, seq = dst IP), 264 (Mirai credentials) | 1000009, 1000010, 1000015 | 1000009, 1000010 | |

Rule files: `mmt-rules/` (10 XML), `rules/` (11 Snort rules, one file per sid) and `rules-suricata/` (9
Suricata rules, one file per sid). `evidence/replay/snort.rules` and `evidence/replay/suricata.rules` are the combined files the replays loaded, repeating the per-sid files, not separate rules (they were `rules/kitsune.rules` and `rules-suricata/kitsune.rules` during the run).
Each rule starts with an `Attack:` / `Signal:` /
`Sources:` / `References:` header, completed after the replays without any change to rule logic (see *How the attack works and how the rule detects it*). The per-engine notes in `rulegen/` hold the signals, thresholds, lab results and the
writers' unattended questions.

All rules were loaded together on every capture, as a deployed IDS would load them. A packet counts as
detected whichever rule fired.

## 4. Results

### 4.1 Scoring

Only the execute parts are scored. Ground truth is the per-packet label. Three attributions map alerts to
packets; the same definitions apply to every engine, ET included:

- **pkt:** the alert was raised on this very packet (Snort `pkt_num`, Suricata `pcap_cnt`). Closest to the
  paper's packet-level scoring. Not defined for MMT, which reports incidents rather than packets.
- **strict:** an execute-part alert carries the packet's bidirectional 5-tuple; for ARP, the sender's
  (MAC, IP) binding. MMT alerts that name no ports fall back to (proto, {ip, ip}). The match is not
  time-bounded: it marks the whole flow. Because it is bidirectional, a victim's replies count with the
  attacker's packets, but Kitsune labels most replies 0, so strict inflates FPR (OS Scan: 0.10).
- **pair:** an alert on the same host pair within ±60 s of the packet. For ARP the pair is {sender IP,
  target IP}; MMT's ARP alerts (rule 257) name only the sender (MAC, IP), so an ARP packet counts when its
  sender or target IP is a sender IP that 257 alerted on within ±60 s. The issue asked for "at or after
  the alert time within the rule's window". The window is symmetric because a threshold alert fires *after*
  the packets that triggered it. 60 s is one window for every rule.

**Binary AUC = (TPR + 1 − FPR) / 2**, the single ROC point of a binary detector, computed the same way as
the paper's 0.5 for Suricata. Each cell below is **TPR / FPR / binary AUC** on the execute part.

| Attack | Snort (ours), pkt | Suricata (ours), pkt | MMT (ours), strict | MMT (ours), pair | ET Open re-run, pkt | ET Open re-run, pair | Paper: Suricata+ET AUC / EER | Paper: Kitsune m=10 / m=1 AUC |
|---|---|---|---|---|---|---|---|---|
| ARP MitM | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0016 / **0.499** | 0.000 / 0.0016 / **0.499** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.50001 / 0.50001 | 0.58423 / 0.79499 |
| Fuzzing | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.5 / 0.5 | 0.99995 / 0.99997 |
| Mirai | 0.012 / 0.0000 / **0.506** | 0.012 / 0.0000 / **0.506** | 0.028 / 0.0003 / **0.514** | 0.041 / 0.0023 / **0.519** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.50046 / 0.50023 | 0.99919 / 0.99857 |
| OS Scan | 0.997 / 0.0000 / **0.999** | 0.000 / 0.0000 / **0.500** | 0.998 / 0.1037 / **0.947** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.998 / 0.1037 / **0.947** | 0.50001 / 0.5 | 0.94805 / 0.94806 |
| SSDP Flood | 1.000 / 0.0000 / **1.000** | 0.999 / 0.0000 / **1.000** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 1.000 / 0.0105 / **0.995** | 0.50001 / 0.50001 | 0.99984 / 0.99997 |
| SSL Renegotiation | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.004 / 0.2395 / **0.382** | 0.032 / 0.2900 / **0.371** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.73159 / 0.34539 | 0.97353 / 0.9392 |
| SYN DoS | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.50003 / 0.50002 | 0.95024 / 0.92289 |
| Video Injection | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.999 / 0.2751 / **0.862** | 0.633 / 0.0003 / **0.816** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.5006 / 0.4997 | 0.85378 / 0.80458 |
| Active Wiretap | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.308 / 0.2627 / **0.523** | 0.544 / 0.1371 / **0.704** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.5 / 0.5 | 0.88221 / 0.90876 |

The full matrix (every ruleset × attribution, with TP/FN/FP/TN) is `evidence/scores.csv`.

#### TPR at fixed FPR, host-tag and swept ROC (added after the first run, 2026-12-05)

Issue #98 added these columns after the first run. They go to a separate file, `scores-roc.csv`
(`scores-roc-repaired.csv` for the repaired run), so every pkt/strict/pair number above is unchanged. The
definitions are those of the `score.py` docstring:

- **Why.** A binary detector gives one ROC point, so its AUC can never exceed (TPR + 1 − FPR) / 2. The paper
  also reports TPR at FPR = 0 and at FPR = 0.001 (Fig. 9), which compares detectors without that cap.
- **Step TPR@FPR** (every attribution): the attribution's TPR when its FPR meets the bound, else 0.
  `tpr_at_fpr0` needs fp = 0; `tpr_at_fpr0001` needs fp / (fp + tn) ≤ 0.001, compared on integer counts.
- **host-tag:** an execute-part alert (the same alerts pkt/strict/pair use) tags every host it names: source
  and destination IP, source and destination MAC, ARP sender and target IP. For Snort and Suricata the fields
  of the packet the alert was raised on count too. Broadcast, multicast and all-zero MACs,
  multicast/broadcast IPs and 0.0.0.0 name no host. An execute-part packet is detected when any of its hosts was tagged
  at or before its timestamp. Unlike the post-hoc `whatif.py` host taint, MACs and ARP IPs count and
  train-part alerts never tag.
- **Swept score:** per execute-part packet, the number of execute-part alerts naming any of its hosts in
  [t − 60 s, t], each alert counted once. Swept AUC is the exact Mann-Whitney statistic of that score
  (P(s+ > s−) + ½ P(s+ = s−)); swept TPR@FPR is the highest TPR over thresholds "score ≥ k" whose FPR
  meets the bound. The swept values sit on the host-tag row.

The paper's Fig. 9 values (arXiv 1802.09089v2, page 13, read from the PDF's text layer; "n/r" = no value
printed for that bar). Suricata is the paper's Suricata+ET baseline; Kitsune m=10 / m=1:

| Attack | TPR@FPR=0: Suricata | Kitsune m=10 | Kitsune m=1 | TPR@FPR=0.001: Suricata | Kitsune m=10 | Kitsune m=1 |
|---|---|---|---|---|---|---|
| ARP MitM | 0 | 0 | 0 | n/r | 0.00047 | 4e-05 |
| Fuzzing | 0 | 0 | 0 | n/r | 0.995 | 1 |
| Mirai | 0 | 0.322297 | 0.321032 | n/r | 0.997 | 0.997 |
| OS Scan | 0 | 0 | 0 | 2e-05 | 0.00985 | 0.00986 |
| SSDP Flood | 0 | 0 | 0 | n/r | 0.999 | 0.999 |
| SSL Renegotiation | 0 | 2.2e-05 | 2.2e-05 | n/r | 0.0247 | 0.0251 |
| SYN DoS | 0 | 0.000142 | 0.000142 | n/r | 0.246 | 0.246 |
| Video Injection | 0 | 0 | 0 | 0.00127 | 0.0106 | 0.0106 |
| Active Wiretap | 0 | 4.2e-05 | 2.3e-05 | 1e-05 | 0.00147 | 0.00046 |

Measured on 2026-12-05 by re-running `score_all.sh` on lg-montimage into a fresh output directory
(`--outdir ~/experiments/kitsune-98/run`, inputs unchanged). The re-run's `scores.csv`, `scores-repaired.csv`,
`detection.csv` and `detection-repaired.csv` are byte-identical to the committed ones, so the
pkt/strict/pair numbers above are unchanged. Values below 0.001 are written in scientific notation.

**Step TPR@FPR**, the same columns as the main table. Each cell is **TPR@FPR=0 / TPR@FPR=0.001**:

| Attack | Snort (ours), pkt | Suricata (ours), pkt | MMT (ours), strict | MMT (ours), pair | ET Open re-run, pkt | ET Open re-run, pair |
|---|---|---|---|---|---|---|
| ARP MitM | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| Fuzzing | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| Mirai | 0.012 / 0.012 | 0.012 / 0.012 | 0 / 0.028 | 0 / 0 | 0 / 0 | 0 / 0 |
| OS Scan | 0.997 / 0.997 | 3.0e-05 / 3.0e-05 | 0 / 0 | 0 / 4.1e-04 | 7.6e-05 / 7.6e-05 | 0 / 0 |
| SSDP Flood | 1.000 / 1.000 | 0.999 / 0.999 | 0 / 0 | 0 / 0 | 2.0e-06 / 2.0e-06 | 0 / 0 |
| SSL Renegotiation | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| SYN DoS | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| Video Injection | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0.633 | 0 / 0 | 0 / 0 |
| Active Wiretap | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |

**host-tag attribution**. Each cell is **TPR / FPR / binary AUC** on the execute part:

| Attack | Snort (ours): TPR / FPR / binary AUC | Suricata (ours): TPR / FPR / binary AUC | MMT (ours): TPR / FPR / binary AUC | ET Open re-run: TPR / FPR / binary AUC |
|---|---|---|---|---|
| ARP MitM | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.566 / 0.0022 / **0.782** | 0.000 / 0.0000 / **0.500** |
| Fuzzing | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** |
| Mirai | 0.992 / 0.0000 / **0.996** | 0.994 / 0.0000 / **0.997** | 0.936 / 0.0000 / **0.968** | 0.000 / 0.0000 / **0.500** |
| OS Scan | 0.998 / 0.4838 / **0.757** | 0.000 / 0.2012 / **0.399** | 0.000 / 0.0000 / **0.500** | 0.998 / 0.4838 / **0.757** |
| SSDP Flood | 1.000 / 0.0097 / **0.995** | 1.000 / 0.0097 / **0.995** | 0.000 / 0.0000 / **0.500** | 1.000 / 0.0120 / **0.994** |
| SSL Renegotiation | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.983 / 0.8681 / **0.558** | 0.000 / 0.0000 / **0.500** |
| SYN DoS | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** |
| Video Injection | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.907 / 0.0837 / **0.912** | 0.000 / 0.0000 / **0.500** |
| Active Wiretap | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.988 / 0.1520 / **0.918** | 0.000 / 0.0000 / **0.500** |

**Swept score**, on the host-tag row. Each cell is **swept AUC / swept TPR@FPR=0 / swept TPR@FPR=0.001**:

| Attack | Snort (ours): swept AUC / TPR@0 / TPR@0.001 | Suricata (ours): swept AUC / TPR@0 / TPR@0.001 | MMT (ours): swept AUC / TPR@0 / TPR@0.001 | ET Open re-run: swept AUC / TPR@0 / TPR@0.001 |
|---|---|---|---|---|
| ARP MitM | **0.500** / 0 / 0 | **0.500** / 0 / 0 | **0.773** / 0 / 0.065 | **0.500** / 0 / 0 |
| Fuzzing | **0.500** / 0 / 0 | **0.500** / 0 / 0 | **0.500** / 0 / 0 | **0.500** / 0 / 0 |
| Mirai | **0.996** / 0.992 / 0.992 | **0.997** / 0.994 / 0.994 | **0.968** / 0.936 / 0.936 | **0.500** / 0 / 0 |
| OS Scan | **0.899** / 0 / 0 | **0.476** / 0 / 0 | **0.500** / 0 / 3.8e-04 | **0.903** / 0 / 0 |
| SSDP Flood | **0.996** / 3.8e-04 / 0.156 | **0.996** / 3.8e-04 / 0.156 | **0.500** / 0 / 0 | **0.995** / 0 / 0.046 |
| SSL Renegotiation | **0.500** / 0 / 0 | **0.500** / 0 / 0 | **0.517** / 0 / 9.8e-04 | **0.500** / 0 / 0 |
| SYN DoS | **0.500** / 0 / 0 | **0.500** / 0 / 0 | **0.500** / 0 / 0 | **0.500** / 0 / 0 |
| Video Injection | **0.500** / 0 / 0 | **0.500** / 0 / 0 | **0.918** / 0.002 / 0.035 | **0.500** / 0 / 0 |
| Active Wiretap | **0.500** / 0 / 0 | **0.500** / 0 / 0 | **0.858** / 0 / 0.003 | **0.500** / 0 / 0 |

What the new columns show:

- **TPR@FPR=0.** Snort and Suricata keep their OS Scan, SSDP Flood and Mirai TPR at FPR = 0, because their
  pkt attribution has no false positive. The paper's Kitsune (m=10 and m=1) scores exactly 0 at FPR = 0 on five
  attacks (ARP MitM, Fuzzing, OS Scan, SSDP Flood, Video Injection), below 2e-4 on three (SSL Renegotiation,
  SYN DoS, Active Wiretap) and 0.32 on Mirai. At FPR = 0.001 Kitsune scores higher than any of our step
  TPR@FPR=0.001 cells on six attacks: Fuzzing, SYN DoS, SSL Renegotiation and Mirai, and by small margins
  ARP MitM (4.7e-04 / 4e-05 against 0) and Active Wiretap (0.0015 / 4.6e-04 against 0). Our cells lead on OS Scan, SSDP Flood and Video Injection.
- **host-tag.** It credits a rule with every later packet of a host it named, so it is an upper bound for
  rules that tag hosts (#96), not a packet-level score. MAC tags explain Mirai (0.99 TPR, no FP), whose
  labelled packets are ARP broadcasts from the infected devices. The IP-only `whatif.py` taint reaches 0.074 there.
  MAC tags also spread over a gateway. On OS Scan the scanned router's MAC carries most of the benign traffic,
  so Snort's FPR rises from 0.10 (strict) to 0.48. MMT Active Wiretap (0.988 / 0.152) matches the
  `whatif.py` taint to three decimals (FPR 0.1520 against 0.1519).
- **Swept AUC.** Compared with the host-tag binary AUC on the same row, it is higher for Snort and ET on
  OS Scan (0.899 and 0.903 against 0.757) and for MMT on Video Injection (0.918 against 0.912). It is lower
  for MMT on ARP MitM (0.773 against 0.782), SSL Renegotiation (0.517 against 0.558) and Active Wiretap
  (0.858 against 0.918), though still above the strict and pair binary AUCs there (at most 0.499, 0.382 and
  0.704). Where no alert names a host, every packet scores 0 and the swept AUC is 0.5. It is a count of alerts, not the paper's anomaly score (§6).

The repaired run (`scores-roc-repaired.csv`; Snort, Suricata and ET only) changes few of these numbers.
Suricata on SSL Renegotiation gains host-tag TPR 0.519 at FPR 0.285 (binary AUC 0.617, swept AUC 0.488).
ET Open on SSDP Flood moves its swept TPR@FPR=0.001 from 0.046 to 0.047. Snort OS Scan pkt TPR@FPR=0 moves
from 0.99723 to 0.99711 (0.997 in both). No other cell above changes at the precision shown.

### 4.2 Per-attack detection

Did any alert fire after the attack started (in the execute part), how long after the first attack packet,
and how many execute-part alerts:

| Attack | Snort | Suricata | MMT | ET Open |
|---|---|---|---|---|
| ARP MitM | no | no | yes, 89.6 s, 27 alerts | no |
| Fuzzing | no | no | no | no |
| Mirai | yes, 37.3 s, 7695 alerts | yes, 31.7 s, 7771 alerts | yes, 31.7 s, 15486 alerts | no |
| OS Scan | yes, 23.3 s, 131013 alerts | yes, 249.3 s, 2 alerts | yes, 248.8 s, 10 alerts | yes, 23.3 s, 5 alerts |
| SSDP Flood | yes, 9.2 s, 1439578 alerts | yes, 9.1 s, 1438438 alerts | no | yes, 5.0 s, 3 alerts |
| SSL Renegotiation | no | no | yes, 0.4 s, 735 alerts | no |
| SYN DoS | no | no | no | no |
| Video Injection | no | no | yes, 24.5 s, 147 alerts | no |
| Active Wiretap | no | no | yes, 19.1 s, 814 alerts | no |

"Detected" here is not the same as useful:
- MMT on ARP MitM: 257 raised 27 alerts, but the ARP packets themselves are labelled 0 (section 5).
- MMT on SSL Renegotiation: most alerts there are rule 256 false positives (section 4.3).
- Snort on OS Scan: the score comes mostly from the SYN-flood rule 1000007 (65,495 alerts) and the
  port-scan rule 1000016 (65,515). The three nmap OS-probe rules fired once each.

### 4.3 False positives on benign traffic

Alerts raised before the capture's first attack packet / alerts inside the train part (both entirely
benign), plus the packet-level FPR on the execute part:

| Capture | Snort | Suricata | MMT | ET Open |
|---|---|---|---|---|
| ARP MitM | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 0 / 0 | 0 / 0 (pkt FPR 0.0000) |
| Fuzzing | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 0 / 0 | 0 / 0 (pkt FPR 0.0000) |
| Mirai | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 4 / 4 | 0 / 0 (pkt FPR 0.0000) |
| OS Scan | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 0 / 0 | 0 / 0 (pkt FPR 0.0000) |
| SSDP Flood | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 0 / 0 | 0 / 0 (pkt FPR 0.0000) |
| SSL Renegotiation | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 488 / 310 | 0 / 0 (pkt FPR 0.0000) |
| SYN DoS | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 0 / 0 | 0 / 0 (pkt FPR 0.0000) |
| Video Injection | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 0 / 0 | 0 / 0 (pkt FPR 0.0000) |
| Active Wiretap | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 0 / 0 | 0 / 0 (pkt FPR 0.0000) |

- **Snort, Suricata and ET Open raised no alert on any benign packet** in any capture. Their pkt FPR is 0
  everywhere; the non-zero strict and pair FPRs come only from attribution (replies, shared host pairs).
- **MMT raised benign alerts in two captures.**
  - SSL Renegotiation: 488 alerts, 310 of them in the train part. These come from rule 256 (RTP
    discontinuity), which fires 1,006 times in that capture on non-video UDP. Rule 256 also fires 812 times
    on Active Wiretap, where it happens to overlap the relayed RTP stream (pair AUC 0.704), so it is a
    loose rule, not a wiretap detector.
  - Mirai: 4 alerts from rule 257 (ARP), before the attack started.
- **MMT strict FPR is high** on SSL Renegotiation (0.24), Video Injection (0.28) and Wiretap (0.26). The
  rule-256 alerts there carry full UDP 5-tuples (`runs/mmt/*/tuples.tsv.gz`); the cause is that strict
  marks whole flows with no time bound. On Video Injection and Wiretap, 256 alerted on the RTP flows
  `192.168.2.13` → `192.168.100.5`, and the execute-part packets of those flows sent before the relay
  started are labelled 0: 376,617 of Video Injection's 376,808 strict FPs and 93,378 of Wiretap's 93,382
  (the rest are ARP packets matching a 257 sender binding). On SSL Renegotiation all 266,973 strict FPs
  are one benign UDP flow, `192.168.3.12:51002` ↔ `192.168.100.5:16868`, on which 256 fired 1,006
  times; the 39 rule-261 alerts sit on the labelled TLS flows.

Rules that fired, per capture (sid ×alerts, whole capture):

| Capture | Snort | Suricata | MMT | ET Open |
|---|---|---|---|---|
| ARP MitM | — | — | 257 ×27 | — |
| Fuzzing | — | — | — | — |
| Mirai | 1000010 ×7695 | 1000010 ×7771 | 257 ×4, 262 ×7715, 263 ×7771 | — |
| OS Scan | 1000001 ×1, 1000007 ×65495, 1000011 ×1, 1000012 ×1, 1000016 ×65515 | 1000001 ×1, 1000021 ×1 | 254 ×7, 262 ×3 | 2002910 ×1, 2010935 ×1, 2010936 ×1, 2010937 ×1, 2010939 ×1 |
| SSDP Flood | 1000006 ×1439578 | 1000006 ×1438438 | — | 2019102 ×3 |
| SSL Renegotiation | — | — | 256 ×1006, 261 ×39 | — |
| SYN DoS | — | — | — | — |
| Video Injection | — | — | 256 ×102, 257 ×45 | — |
| Active Wiretap | — | — | 256 ×812, 257 ×2 | — |

ET Open's alerts were 5 `ET SCAN Suspicious inbound to <db> port` / `Potential VNC Scan` hits on OS Scan
(sids 2002910, 2010935–2010939) and 3 `ET DOS Possible SSDP Amplification Scan in Progress` hits
(2019102) on SSDP Flood. Both are threshold rules (one alert per window), so they score 0.5 under pkt
attribution and about 0.95–0.995 under pair attribution. The paper's Suricata+ET AUCs of 0.50001 are the
packet-level reading of this kind of output.

### 4.4 Secondary run: truncation repaired

Both the Snort and Suricata writers found in their labs that a frame cut to the 200-byte snap is flagged as
truncated (`116:6` / `ipv4.trunc_pkt`) and not decoded past IP. 56–98% of the surveillance frames are
cut (section 1.1, `evidence/cut_frames.tsv`). To check whether that explains the misses, the same rulesets were replayed on copies
made with `tcprewrite --fixlen=trunc` (`repair.sh`). It shrinks each IP length field to the captured bytes
and adds none; packet count and order are unchanged.

The repaired run changed almost nothing (`evidence/scores-repaired.csv`). The only new alerts were 3 from
Suricata 1000008 on SSL Renegotiation (pkt TPR 0, pair AUC 0.508); Snort's OS Scan count moved by 16 alerts. So
**truncation is not why the rules missed**: the frames the rules look for are short ones (SYNs, M-SEARCH
requests, request lines), which were never cut. Section 5 gives the real reasons. MMT was not re-run, since
it already decodes cut frames: it reports the captured payload length.

### 4.5 Other public rulesets

Added after the first PR review round, to see whether any freely available ruleset covers these attacks.
Five more sets were replayed on the same captures and scored the same way (sources, hashes and load
notes: `evidence/public/README.md`). Each cell is **pkt AUC / pair AUC** (strict is in
`evidence/scores.csv`):

| Attack | Snort 3 community (4,041) | Snort port_scan + arp_spoof | Suricata shipped events (369) | TGI hunting (256) | PT AttackDetection (186) |
|---|---|---|---|---|---|
| ARP MitM | 0.500 / 0.616 | 0.500 / 0.565 | 0.599 / 0.502 | 0.500 / 0.500 | 0.500 / 0.500 |
| Fuzzing | 0.500 / 0.500 | 0.500 / 0.726 | 0.554 / 0.501 | 0.500 / 0.500 | 0.500 / 0.500 |
| Mirai | 0.400 / 0.382 | 0.492 / 0.305 | 0.498 / 0.498 | 0.500 / 0.500 | 0.500 / 0.500 |
| OS Scan | 0.500 / 0.947 | 0.500 / 0.775 | 0.140 / 0.052 | 0.500 / 0.500 | 0.500 / 0.500 |
| SSDP Flood | 1.000 / 0.931 | 0.500 / 0.852 | 0.207 / 0.500 | 0.500 / 0.500 | 0.500 / 0.500 |
| SSL Renegotiation | 0.500 / 0.500 | 0.500 / 0.245 | 0.713 / 0.496 | 0.500 / 0.500 | 0.500 / 0.500 |
| SYN DoS | 0.500 / 0.500 | 0.500 / 0.355 | 0.574 / 0.378 | 0.500 / 0.500 | 0.500 / 0.500 |
| Video Injection | 0.500 / 0.750 | 0.500 / 0.358 | 0.501 / 0.501 | 0.500 / 0.500 | 0.500 / 0.500 |
| Active Wiretap | 0.500 / 0.473 | 0.500 / 0.534 | 0.598 / 0.501 | 0.500 / 0.500 | 0.500 / 0.500 |

Alerts on the whole capture / alerts before the first attack packet (benign):

| Capture | Snort 3 community (4,041) | Snort port_scan + arp_spoof | Suricata shipped events (369) | TGI hunting (256) | PT AttackDetection (186) |
|---|---|---|---|---|---|
| ARP MitM | 72 / 8 | 55 / 18 | 2339489 / 1215042 | 0 / 0 | 0 / 0 |
| Fuzzing | 0 / 0 | 51 / 27 | 2035165 / 1179726 | 0 / 0 | 0 / 0 |
| Mirai | 58392 / 36485 | 4054 / 2437 | 1599 / 851 | 0 / 0 | 0 / 0 |
| OS Scan | 10 / 0 | 36 / 29 | 1259313 / 1056797 | 0 / 0 | 0 / 0 |
| SSDP Flood | 2879384 / 235 | 459 / 448 | 1543369 / 1533622 | 0 / 0 | 0 / 0 |
| SSL Renegotiation | 47 / 47 | 288 / 139 | 1306823 / 771633 | 0 / 0 | 0 / 0 |
| SYN DoS | 108 / 106 | 503 / 481 | 1684184 / 1634581 | 0 / 0 | 0 / 0 |
| Video Injection | 307 / 285 | 288 / 239 | 2421209 / 2086749 | 0 / 0 | 0 / 0 |
| Active Wiretap | 55 / 17 | 42 / 21 | 2119700 / 1212786 | 0 / 0 | 0 / 0 |

- **Snort 3 community rules** catch the SSDP Flood exactly (pkt AUC 1.000, `SERVER-OTHER SSDP M-SEARCH
  ssdp-all potential amplified DDoS attempt`, sid 45157, plus `INDICATOR-SCAN UPnP service discover
  attempt`, 1917). That matches our Snort and Suricata rules. Their other hits are ICMP and SNMP
  informational rules (`PROTOCOL-ICMP PING`, `… port unreachable`, `PROTOCOL-SNMP request tcp`), which
  fire on benign traffic too (Mirai pkt AUC 0.400) and, credited to the host pair, on the OS Scan
  attacker (pair 0.947 from 10 alerts).
- **Snort's `port_scan` and `arp_spoof` inspectors** report incidents, so pkt AUC is 0.5 everywhere. Under
  pair attribution `port_scan` reaches 0.775 on OS Scan, but both inspectors alert throughout the benign
  parts (18–481 alerts per capture before the attack starts; `arp_spoof` 112:1 is "unicast ARP request").
- **Suricata's shipped event rules** are dominated by `SURICATA IPv4 truncated packet` (2200003), which fires on
  every 200-byte-cut frame. That gives high TPR and FPR together, so the AUC sits around 0.5 (0.713 on
  SSL Renegotiation, where more attack than benign frames are cut). This is an artefact of the
  truncation, not detection.
- **TGI hunting and PT AttackDetection rules** raised no alert on any capture. Hunting rules look for
  tooling domains, user agents and policy events; the PT rules look for specific CVE exploits. Neither
  shows up in these attacks.

So none of the extra public sets changes the picture of §4.1. The one attack a public signature covers
well, SSDP Flood, is also the one our rules cover. Nothing public detects OS Scan at packet level, and
nothing detects the other seven attacks.

## 5. Why most attacks are missed: what the labels mark

`attack_profile.tsv` and `posthoc.txt` describe the execute-part packets labelled 1. These checks ran
after scoring, and no rule was changed afterwards.

| Capture | What the label=1 packets are |
|---|---|
| SYN DoS | 5,312 of the 7,038 are ACK/PSH packets of **one HTTPS session**, camera `192.168.3.11:443` → `192.168.100.5:63453`. The execute part holds **25 SYNs to the camera in total**. No SYN flood is visible, so no SYN-flood rule (ours or ET) can fire |
| Fuzzing | 424,453 are the camera's UDP video stream to the DVR (`192.168.2.13` → `192.168.100.5`), labelled as relayed. The fuzzer's own 8,324 packets are **UDP to port 51002, mostly IP fragments**, not HTTP CGI requests. All three writers built HTTP request-line rules from the issue's "random commands sent to the cameras' web-server CGIs" |
| ARP MitM | The 1,145,272 labelled packets are relayed camera → DVR traffic. **No ARP packet is labelled 1** (ARP share 0.000), so even a perfect ARP-poisoning alert scores TPR 0 at packet level |
| Mirai | 86.4% (554,848) are **ARP broadcasts from one infected device**. The telnet scan (6/23: 9,466) and brute force are a small slice, which caps any telnet/scan rule at a few % TPR |
| SSL Renegotiation | 88,812 are the camera's TLS packets from port 443 (`192.168.3.11` → `192.168.100.5`). Our rules count client handshake records or encrypted ChangeCipherSpec. Snort and Suricata 1000008 stayed silent; MMT 261 fired 39 times |
| OS Scan | 65,564 of 65,700 are `192.168.2.7` → `192.168.2.1`, mostly nmap's SYN port-scan phase, which is why the generic SYN rules carry Snort's 0.997 TPR |
| SSDP Flood | 1,439,599 unicast SSDP packets `192.168.3.11` → `192.168.100.5:1900` in 67 s: the case a rate rule is built for |
| Video Injection | 102,485 RTP packets `192.168.2.13` → `192.168.100.5` (ports 18844, 24934), which MMT 256 tracks |

Two of these (SYN DoS, Fuzzing) mean that the published capture does not show the attack as the paper's
Table III names it: no flood of SYNs, and no web-CGI fuzzing. Two others (ARP MitM, Mirai) mean that the
labels mark the consequence of the attack (relayed or post-infection traffic) rather than the attack's
packets. Packet-level TPR therefore measures something a signature cannot see, which is also why the paper's
Suricata sits at 0.5.

## 6. Limits

- **200-byte truncation.** Payload rules see at most ~146 bytes of TCP payload. Snort and Suricata do not
  decode a cut frame past IP; the repaired run shows this did not change the outcome here (4.4).
- **MitM labelling.** For ARP MitM, Video Injection and Active Wiretap every relayed packet is labelled 1, so
  packet-level TPR rewards detectors that flag whole host pairs, not the attack packets.
- **Packets vs incidents.** Snort and Suricata report packets; MMT and threshold-style ET rules report
  incidents (one alert per window). pkt attribution is undefined for MMT, and strict and pair favour
  incident-style alerts. All three are reported, with the same definitions for every engine.
- **ET snapshot.** The 2017 ET ruleset was not found; current ET Open (53,116 rules) was used instead.
- **Lab traces.** Only MMT 254, 260 and 261 were proven on real tool traffic (cyberlab); the rest on crafted
  or Docker-lab traces, so every rule is at most PARTIAL by the skills' own standard. SFuzz, Saddam,
  THC-SSL-DOS and Mirai were re-implemented from their sources, or approximated with openssl, not run.
- **Skill steps not run.** No `check/` registration or regression in mmt-security (that checkout was used
  read-only). `check_attack_signal.py` was not run by the writers; it was run after the replays, when the
  rule headers and the attack-signal section were completed (it passes now). The cyberlab provenance step
  of `test_rule.sh` was not run for the crafted traces (`rulegen/*.md`).
- **Paper numbers.** The baseline values were read from the rendered Fig. 9, as given in the issue.
  The TPR@FPR values of §4.1 were read from the PDF's text layer.
- **Swept score.** It counts alerts: the alert tables store no severity or confidence, so the swept ROC is an
  alert-count proxy, not a detector score.
- **Other scorers.** The CIC-IDS2017 (#90) and US26 (#91) scorers are independent copies; #98 did not add
  these columns to them.

## 7. Reproduction

```bash
# on lg-montimage; paths are defaults in evidence/scripts/env.sh (override via env)
mkdir -p ~/datasets/kitsune && cd ~/datasets/kitsune
wget -c https://archive.ics.uci.edu/static/public/516/kitsune+network+attack+dataset.zip -O kitsune.zip
H=<repo>/examples/2026-12-02-kitsune/evidence/scripts
bash $H/prep.sh                       # extract pcaps + labels, captures.tsv (split)
chmod 644 ~/datasets/kitsune/extracted/*/*   # the zip stores 0700 files; the engine containers must read them
for n in $(awk 'NR>1{print $1}' ~/experiments/kitsune/captures.tsv); do
  bash $H/pkt_table.sh "$n" "$(awk -F'\t' -v n=$n '$1==n{print $2}' ~/experiments/kitsune/captures.tsv)"; done
# ET Open: rules.emergingthreats.net/open/suricata-7.0.17/emerging.rules.tar.gz -> ~/experiments/kitsune/et/
#   tar xzf ...; cat rules/*.rules | grep '^alert' > enabled.rules
bash $H/build_mmt.sh                  # compile mmt-rules/*.xml into the MMT run dir
PAR=3 bash $H/run_all.sh              # snort suricata mmt et-suricata, full captures
bash $H/score_all.sh                  # scores.csv, detection.csv
bash $H/repair.sh && CAPS=~/experiments/kitsune/captures-repaired.tsv OUT_SUFFIX=-repaired \
  bash $H/run_all.sh snort suricata et-suricata && bash $H/score_all.sh --out out-repaired --rulesets snort,suricata,et-suricata
python3 $H/profile.py > attack_profile.tsv   # post-hoc only
# public rulesets (§4.5): download into ~/experiments/kitsune/public/ as in evidence/public/README.md, then
PAR=3 bash $H/run_all.sh comm-snort snort-inspectors suricata-events hunting-suricata pt-suricata && bash $H/score_all.sh
bash $H/posthoc.sh > posthoc.txt              # post-hoc only; also writes cut_frames.tsv
# §4.1 TPR@FPR / host-tag / swept ROC (#98): rescore into a fresh dir; inputs still come from $KIT_EXP
bash $H/score_all.sh --outdir ~/experiments/kitsune/roc-98            # scores-roc.csv (+ scores, detection)
bash $H/score_all.sh --out out-repaired --outdir ~/experiments/kitsune/roc-98 --rulesets snort,suricata,et-suricata
```

## 8. Bundle

| Path | Contents |
|---|---|
| `mmt-rules/`, `rules/`, `rules-suricata/` | The generated rules |
| `rulegen/{mmt,snort,suricata}.md` | Per-engine generation notes: signals, sources, thresholds, lab results, unattended questions |
| `lab/{mmt,snort,suricata}/` | Lab generators and test pcaps (all < 1 MB, 200-byte snap; none from Kitsune) |
| `evidence/scripts/` | The harness |
| `evidence/replay/{snort,suricata}.rules` | The combined Snort and Suricata rule files the replays loaded (the per-sid files concatenated) |
| `evidence/captures.tsv` | Per-capture metadata and split |
| `evidence/scores.csv`, `evidence/detection.csv` | Main run |
| `evidence/*-repaired.*` | The truncation-repaired run |
| `evidence/scores-roc.csv`, `evidence/scores-roc-repaired.csv` | TPR@FPR, host-tag and swept ROC per ruleset × attribution (§4.1, added after the first run) |
| `evidence/runs/<ruleset>/<capture>/` | `counts.tsv`, `tuples.tsv.gz`, a 50-line `sample.txt` and `status` per replay (`runs-repaired/` likewise) |
| `evidence/et-open/` | ET Open ruleset id, sha256, load log |
| `evidence/public/README.md` | The five other public rulesets of §4.5: sources, hashes, what was run and what was not |
| `evidence/attack_profile.tsv`, `evidence/posthoc.txt` | Post-hoc label analysis |
| `evidence/cut_frames.tsv` | Frames cut to the 200-byte snap, first 300k packets per capture |

No pcap or dataset CSV from Kitsune is committed. The only pcaps in the bundle are the writers' crafted or lab traces in `lab/` (each under 1 MB, with generator and provenance), as in the other example bundles.

**Citation.** Y. Mirsky, T. Doitshman, Y. Elovici, A. Shabtai, "Kitsune: An Ensemble of Autoencoders for
Online Network Intrusion Detection", NDSS 2018. Dataset: UCI Machine Learning Repository,
DOI 10.24432/C5D90Q, CC BY 4.0.
