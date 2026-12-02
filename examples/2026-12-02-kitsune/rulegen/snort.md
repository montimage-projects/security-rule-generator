# Kitsune (NDSS 2018) - Snort 3 rules, issue #89

Engine: Snort 3.7.3.0 (image snort-rule-generator/snort:3.7.3.0, id d3fd490660a5), run only on lg-remote through
skills/snort-rule-generator/scripts/snort.sh. Skill: snort-rule-generator v1.4.0, **unattended** mode (no push, no PR, no issue).

Fairness: rules were written from tool source code, tool docs and RFCs only. Every test trace is a **crafted (synthetic)**
scapy trace made by lab/snort/gen_traces.py. No Kitsune pcap, CSV, label file or Kaggle copy was opened, read or replayed, and
the dataset path (~/datasets/kitsune) was never touched. Disclosure: the setup check ran `ls ~/experiments/kitsune` (the parent of
this work dir) and printed only its directory names (bin, et, logs, mmt-run, out, pkts). No file in it was opened and nothing was
derived from it.

Files
- Rules: rules/<sid>.<name>.rules (one alerting rule each, with an Attack/Signal/Sources/References/Thresholds/Lab header) and
  rules/kitsune.rules (all 11 rules; lints clean together; in the bundle: evidence/replay/snort.rules).
- Lab: lab/snort/gen_traces.py (generator), lab/snort/*.pcap (+ .provenance.json, origin "crafted (synthetic)", snaplen 200),
  lab/snort/run_tests.sh, lab/snort/run_tests.log (raw output of the run reported below).

## Engine finding that shapes every rule: truncated frames are discarded

The Kitsune captures are cut to 200 bytes per frame. Snort 3 does not decode past IPv4 when the IP total length is larger than
the captured length. `snort.sh module ipv4` lists that decoder event as `116:6 (ipv4) IPv4 datagram length > captured length`. The
packet counts as a **discard** and no tcp/udp rule sees it. Measured on lg-remote with catch-all rules (sid 9000001 tcp, 9000002 udp):

| trace | frames | discards (cut to 200 B) | udp/tcp catch-all alerts, cut | same, full-size |
|---|---|---|---|---|
| ssdp_flood.attack | 3000 | 1501 | 1500 udp | 3000 udp |
| fuzzing.attack | 592 (first build) | 44 | 582 tcp | 620 tcp |

So every rule here keys on frames that are 200 bytes or less **on the wire** (SYNs, ICMP probes, M-SEARCH, short request lines,
login-failure replies, the TLS CCS+Finished segment). Consequences:
- SSDP: the camera responses (~300 B) are invisible; only Saddam's spoofed M-SEARCH requests (~170 B frames) can be matched.
- Fuzzing: SFuzz "sequence=" payloads are expanded to maxseqlen=10024 bytes, so those requests are invisible; only the short
  "literal=" requests can be matched.
- SSL renegotiation: the client's encrypted ClientHello / ClientKeyExchange flights are larger than 200 B and invisible.
- Error-reply storms (HTTP 4xx with an HTML body) and SSDP response floods were dropped as rule ideas for this reason.

## Commands (all on lg-remote, work dir ~/experiments/kitsune/lab-snort)

    S=~/workspace/montimage-projects/security-rule-generator-kitsune/skills/snort-rule-generator/scripts
    cd ~/experiments/kitsune/lab-snort/lab && python3 gen_traces.py out      # writes <name>.full.pcap, then editcap -F pcap -s 200 -> <name>.pcap
    cd ~/experiments/kitsune/lab-snort && bash run_tests.sh                   # i.e. for each file:
    $S/snort.sh info
    $S/snort.sh lint --rules rules/<sid>.<name>.rules --log lint-<file>.log   # and: --rules rules/kitsune.rules
    $S/snort.sh replay --rules rules/kitsune.rules --pcap lab/out/<trace>.pcap --out replay/<trace>
    $S/snort.sh count --alerts replay/<trace>/alert_json.txt

Replaying the **combined** kitsune.rules on every trace also serves as the cross-fire check: the benign column below is the number
of alerts from **any** of the 11 rules. Counts are on the 200-byte-cut traces unless marked "full".

test_rule.sh was not used: its provenance check needs a cyberlab verify.json (or a sidecar with "cyberlab_verify": "pass"),
and these traces are crafted and not cyberlab-verified. No such field was written. Lint/replay/count are the same snort.sh
calls test_rule.sh makes.

Lint: all 11 files and kitsune.rules → exit 0 (LINT-OK). NOTE lint-perf "has no fast pattern" for 1000001, 1000002, 1000007,
1000010, 1000011, 1000012, 1000016. These are header-only or pcre-only rules, evaluated on every packet of their port group; accepted.

Header check: `check_attack_signal.py` needs `--explanation` or `--report` (it does not check a rule file alone). No per-rule
attack-signal.md or report.md was written in this batch run, so the check was not run. The rule headers carry Attack / Signal /
Sources / References and two extra lines, Thresholds and Lab, as the task requires.

## Per attack

### OS Scan (nmap -O) - sids 1000001 (main), 1000011, 1000012, 1000016
- 1000001 rules/1000001.os_scan_nmap_t3_probe.rules: TCP flags exactly SYN+FIN+PSH+URG (nmap T3 probe). One packet, no threshold.
- 1000011 rules/1000011.os_scan_nmap_ecn_probe.rules: flags exactly SYN+ECE+CWR and window 3 (nmap ECN probe). No threshold.
- 1000012 rules/1000012.os_scan_nmap_ie_probe.rules: ICMP echo request with code 9 (nmap IE probe 1). No threshold.
- 1000016 rules/1000016.os_scan_syn_portscan.rules: SYN (ACK/FIN/RST/PSH/URG clear) 20 in 2 s by source (the port discovery
  that -O runs first; same logic as TII 1000007).
- Sources: https://nmap.org/book/osdetect-methods.html; https://nmap.org/book/osdetect-usage.html;
  https://github.com/nmap/nmap/blob/master/osscan2.cc (prbWindowSz line 119; ECN line 1785; T3 line 1824; IE lines 1870-1875);
  https://nmap.org/book/man-port-scanning-techniques.html. ATT&CK T1046 (fetched).
- Thresholds: none for the three fixed probes; 20 SYN / 2 s by source for the scan (nmap -T3 sends hundreds per second, a DVR
  or browser < 10 per second).
- Lab (os_scan.attack.pcap: 202-port SYN scan, 6 SEQ probes, 2 IE, ECN, T2-T7, U1; os_scan.benign.pcap: 20 HTTP sessions,
  an RFC 3168 ECN-setup SYN with window 64240, ordinary pings):
  attack → 1000001: 1, 1000011: 1, 1000012: 1, 1000016: 190 (also 1000007: 170, cross-fire); benign → 0.
- Limits: the fixed probes are only a few packets per target, so per-packet recall rests on 1000016. The U1 probe (300 B) is
  above the snap. An OS scan with -Pn --top-ports small, or a T3-less nmap version, would only hit the probes that remain.
- Status: **PARTIAL** (crafted traces; nmap timing UNTESTED).

### Fuzzing (SFuzz) - sid 1000002
- rules/1000002.fuzzing_sfuzz_http_request.rules: TCP to $HTTP_PORTS, flow:to_server, payload starts with an HTTP method and within
  the next 120 bytes holds an SFuzz token: a printf conversion that is not valid percent-encoding (%n %s %p %x %% %# %.), a lone
  %<hex>, AREALLYBADSTRING, 48+ "A", a raw 0x99/0xCB/0xCD byte, or ../etc.
- Sources: https://github.com/foreni-packages/sfuzz (sfuzz-sample/basic.http, basic-fuzz-strings.list, http-etc-enumeration.list);
  https://www.rfc-editor.org/rfc/rfc3986#section-2.1. ATT&CK T1595.002 (fetched).
- Thresholds: none (each fuzz request is an attack packet).
- Lab (fuzzing.attack.pcap: 84 requests = 21 SFuzz tokens x 4 templates, reqwait 200 ms; fuzzing.benign.pcap: 40 camera web-UI
  requests with %20/%2D/%2F escapes, Basic auth, a 404 favicon): attack → 56 alerts (cut) / 68 (full); benign → 0.
  The 28 misses on the cut trace: 12 requests whose 10 KB sequence payload is above the snap (discarded), and 16 whose token is a
  valid percent-escape prefix (%20s, %08x, %99999999999s), which the rule leaves alone so as not to fire on normal URLs.
- Limits: only the camera web server (on an $HTTP_PORTS port, i.e. 80/81/8000/8080/...) is covered. SFuzz on a non-HTTP port is missed.
- Status: **PARTIAL** (crafted traces; real SFuzz framing UNTESTED).

### Video Injection (Video Jack) - no rule (sid 1000003 not used)
- Reason: Video Jack is a MitM (ARP poisoning) that replaces RTP payload in a live stream with a recorded clip. The injected
  packets are well-formed RTP with the camera's addresses and ports. The only marks are across packets: SSRC/sequence/timestamp
  discontinuities, duplicates, MAC changes. A Snort 3 rule sees one packet (plus flowbits and rate counters) and cannot compare
  fields between packets; its ARP part is not matchable by a rule (see ARP MitM). Out of scope for Snort rules.

### ARP MitM (Ettercap) - no rule (sid 1000004 not used)
- Reason: Snort 3 text rules cover ip/tcp/udp/icmp and services; ARP frames cannot be matched by a rule. Snort 3 has an arp_spoof
  inspector. `snort.sh module arp_spoof` prints its configuration (`arp_spoof.hosts[].ip`, `arp_spoof.hosts[].mac`) and its built-in
  events 112:1 unicast ARP request, 112:2 ethernet/ARP mismatch for source hardware address, 112:3 the same for the destination
  in a reply, and 112:4 attempted ARP cache overwrite attack. That is snort.lua configuration with a static IP→MAC host table, not
  a rule, and it is outside this skill's scope. Ettercap also turns off kernel IP forwarding (src/os/ec_linux.c `disable_ip_forward`,
  line 35) and forwards in user space, so no kernel ICMP-redirect side effect can be relied on.
  Sources: https://github.com/Ettercap/ettercap/blob/master/src/os/ec_linux.c; https://docs.snort.org/; ATT&CK T1557.002 (fetched).

### Active Wiretap (Raspberry Pi bridge) - no rule (sid 1000005 not used)
- Reason: a transparent L2 bridge forwards frames unchanged. Nothing in any packet differs; the only effect is added latency and
  jitter, i.e. timing. No signature exists for any rule engine.

### SSDP Flood (Saddam) - sid 1000006
- rules/1000006.ssdp_flood_unicast_msearch.rules: UDP to port 1900 at a unicast address (not 239.255.255.250), payload starts
  "M-SEARCH * HTTP/1.1" and holds "ssdp:discover", 20 per second by source (= the spoofed victim, the DVR).
- Sources: https://github.com/OffensivePython/Saddam/blob/master/Saddam.py (PAYLOAD['ssdp']; __send builds src=target,
  dst=reflector:1900); https://openconnectivity.org/upnp-specs/UPnP-arch-DeviceArchitecture-v2.0-20200417.pdf (UDA 2.0: search
  is multicast to 239.255.255.250:1900; a unicast M-SEARCH goes to one known device, which should answer within 1 s).
  ATT&CK T1498.002 (fetched).
- Thresholds: 20/s by source. A control point sends a multicast search 2-3 times, or a unicast M-SEARCH to one known device.
  Saddam loops over every reflector as fast as Python can send. A legitimate tool that unicast-probes a whole subnet quickly
  would also fire.
- Lab (ssdp_flood.attack.pcap: 1500 spoofed M-SEARCH to 8 cameras in 1.5 s, each answered; ssdp_flood.benign.pcap: 4 multicast
  searches x3, 24 responses each, NOTIFY alive): attack → 1480 (= 1500 - 20 held by detection_filter); benign → 0.
  The 1500 camera responses are discarded on the cut trace (above the snap).
- Limits: if the Kitsune "SSDP flood" is cameras sending advertisements without spoofed requests (NOTIFY or unsolicited responses),
  this rule misses it, and the response frames are above the snap anyway. See question 3.
- Status: **PARTIAL** (crafted traces; Saddam rate UNTESTED).

### SYN DoS (hping3) - sid 1000007
- rules/1000007.syn_dos_hping3.rules: SYN (ACK/FIN/RST/PSH/URG clear, ECN bits ignored) 40 per second by destination (TII 1000001 logic).
- Sources: https://www.rfc-editor.org/rfc/rfc4987; https://github.com/antirez/hping (DEFAULT_SRCWINSIZE 512, not used by the rule);
  examples/2026-11-19-tii-ssrc-23/rules/1000001.tcp_syn_flood.rules. ATT&CK T1498.001, T1499.001 (fetched).
- Thresholds: 40/s per destination. A camera sees < 10 new connections per second.
- Lab (syn_dos.attack.pcap: 2000 SYN at 2000/s, window 512, incrementing source port; syn_dos.benign.pcap: 40 web sessions + 6
  parallel connects): attack → 1960 (also 1000016: 1980, cross-fire); benign → 0.
- Status: **PARTIAL** (crafted traces; real hping3 rate UNTESTED).

### SSL Renegotiation (THC-SSL-DOS) - sid 1000008
- rules/1000008.ssl_renegotiation_encrypted_ccs.rules: TCP, established, a TLS ChangeCipherSpec record header (14 03 0x, x<=3)
  whose length is 17-96 instead of 1, i.e. a CCS protected by an already active cipher, which only exists inside a renegotiation.
  3 in 10 s by source.
- Sources: https://github.com/cyberaz0r/thc-ssl-dos_mod/blob/master/src/thc-ssl-dos.c (SSL_renegotiate loop, default 443);
  http://vincent.bernat.im/en/blog/2011-ssl-dos-mitigation.html; https://www.rfc-editor.org/rfc/rfc2246 (6.2.3: each record
  becomes TLSCiphertext under the current cipher state; 7.1: ChangeCipherSpec is one byte of value 1);
  https://www.rfc-editor.org/rfc/rfc5746. CVE-2011-1473 (fetched from cveawg.mitre.org); ATT&CK T1499.002 (fetched; names the
  SSL renegotiation attack).
- Thresholds: 3/10 s by source. A benign handshake has one plaintext CCS of length 1. The visible packet per renegotiation is the
  server's CCS+Finished segment (~90 B payload), so the bot's own oversized flights do not matter.
- Lab (ssl_reneg.attack.pcap: 4 TLSv1 sessions x 60 renegotiations; ssl_reneg.benign.pcap: 20 full TLSv1 handshakes + application
  data): attack → 237 cut (240 server CCS - 3) / 474 full (client CCS too); benign → 0.
- Limits: if the server sends NewSessionTicket or other records ahead of CCS in the same >200 B segment, that segment is discarded
  and the rule sees nothing. THC-SSL-DOS -r (reconnect mode, used when the server refuses client renegotiation) is not covered:
  every handshake is then fresh and plaintext.
- Status: **PARTIAL** (crafted record layout; real OpenSSL segmenting UNTESTED).

### Mirai - telnet credential brute force: sid 1000009 (main) + 1000015; scanning: sid 1000010
- 1000009 rules/1000009.mirai_telnet_bruteforce_failures.rules: from port 23/2323 to the client, a reply containing "ncorrect"
  (the failed-login string Mirai itself waits for, TABLE_SCAN_NCORRECT), 3 per 60 s by destination (the bot).
- 1000015 rules/1000015.mirai_busybox_token.rules: to 23/2323, "/bin/busybox " + an all-uppercase token of 4+ letters
  (TABLE_SCAN_QUERY = "/bin/busybox MIRAI"), sent after a successful login. One packet.
- 1000010 rules/1000010.mirai_telnet_scan.rules: SYN to 23/2323, 20 per 10 s by source (TII 1000015 logic, by_src).
  Mirai's seq = destination-IP fingerprint cannot be written in Snort 3 (no rule option compares two header fields).
- Sources: https://github.com/jgamblin/Mirai-Source-Code (mirai/bot/scanner.c: credential table, send() of user/password lines
  463-480, raw SYN lines 117-121/219-225, SCANNER_RAW_PPS 160 in scanner.h; mirai/bot/table.c: XOR-0x22 strings decoded to
  "ncorrect" and "/bin/busybox MIRAI"); https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis.
  ATT&CK T1110.001, T1046, T1059.004 (fetched).
- Thresholds: 3 failed logins / 60 s per bot (a person mistypes once or twice); 20 telnet SYN / 10 s per source (Mirai sends 160
  per second).
- Lab: mirai_bruteforce.attack.pcap (10 telnet attempts with table credentials, 9 failures then a success with enable/system/
  shell/sh/busybox MIRAI); mirai_bruteforce.benign.pcap (a character-mode human login using "/bin/busybox ls", a line-mode
  client failing once then succeeding): attack → 1000009: 6 (9 failures - 3), 1000015: 1; benign → 0.
  mirai_scan.attack.pcap (400 raw SYN to random IPv4, 23/2323 at 9:1, seq = daddr); mirai_scan.benign.pcap (12 IoT devices to
  their cloud on 80/443, one admin telnet): attack → 1000010: 380 (also 1000016: 380, cross-fire); benign → 0.
- Limits: 1000009 needs a busybox-style "Login incorrect" reply (other telnetd banners are missed). 1000015 fires once per
  infection only.
- Status: **PARTIAL** (crafted traces).

## Cross-fire (all rules on all traces, cut)
Benign traces: 0 alerts from any rule. Expected overlaps on attack traces: 1000007 and 1000016 both fire on any SYN flood or
scan (os_scan, syn_dos, mirai_scan). The scan rule 1000016 counts per source and the flood rule 1000007 per destination.

## Unattended questions (recommended answer taken)
1. Use cyberlab (clone montimage-projects/cyberlab on lg-remote) or crafted scapy traces? → **Crafted**, as the task allows. Several
   attacks (Saddam spoofing, nmap OS probes, Mirai raw SYN, THC renegotiation) need raw-socket tools in a lab that cyberlab missions
   do not ship. Each trace is labelled "crafted (synthetic)" and every rule is at most PARTIAL.
2. Evaluate the Kitsune captures as-is, or "repair" them first (tcprewrite --fixlen=pad) so Snort decodes frames cut at 200 B? →
   **As-is (no)**. Padding invents payload bytes. Rules were written to need only frames of 200 B or less. The harness owner
   should know that Snort 3 discards every frame over 200 B on the wire (see the engine finding).
3. SSDP: detect the spoofed request side (Saddam's design) or the response flood the task describes ("cameras spam the DVR")?
   → **Request side**, because responses are above the snap and discarded. If the Kitsune flood has no spoofed requests, sid 1000006
   misses it.
4. OS Scan: alert only on nmap's fixed OS probes, or also on the SYN port scan -O runs first? → **Both** (1000016 as an extra
   sid, so per-packet recall does not rest on a handful of probes), with the overlap with 1000007 documented.
5. Mirai brute force: payload credential match or failure-reply storm? → **Failure-reply storm** (1000009: the skill's documented
   "failure reply + detection_filter" pattern, string taken from Mirai's own table), plus the busybox token (1000015).
6. Open a PR or comment on the issue? → **No** (unattended; files are left uncommitted in the repo).

## Summary

```json
{
 "engine": "Snort",
 "rules": [
  {
   "attack": "OS Scan",
   "id": 1000001,
   "file": "rules/1000001.os_scan_nmap_t3_probe.rules",
   "tested": true,
   "attack_alerts": 1,
   "benign_alerts": 0
  },
  {
   "attack": "OS Scan",
   "id": 1000011,
   "file": "rules/1000011.os_scan_nmap_ecn_probe.rules",
   "tested": true,
   "attack_alerts": 1,
   "benign_alerts": 0
  },
  {
   "attack": "OS Scan",
   "id": 1000012,
   "file": "rules/1000012.os_scan_nmap_ie_probe.rules",
   "tested": true,
   "attack_alerts": 1,
   "benign_alerts": 0
  },
  {
   "attack": "OS Scan",
   "id": 1000016,
   "file": "rules/1000016.os_scan_syn_portscan.rules",
   "tested": true,
   "attack_alerts": 190,
   "benign_alerts": 0
  },
  {
   "attack": "Fuzzing",
   "id": 1000002,
   "file": "rules/1000002.fuzzing_sfuzz_http_request.rules",
   "tested": true,
   "attack_alerts": 56,
   "benign_alerts": 0
  },
  {
   "attack": "SSDP Flood",
   "id": 1000006,
   "file": "rules/1000006.ssdp_flood_unicast_msearch.rules",
   "tested": true,
   "attack_alerts": 1480,
   "benign_alerts": 0
  },
  {
   "attack": "SYN DoS",
   "id": 1000007,
   "file": "rules/1000007.syn_dos_hping3.rules",
   "tested": true,
   "attack_alerts": 1960,
   "benign_alerts": 0
  },
  {
   "attack": "SSL Renegotiation",
   "id": 1000008,
   "file": "rules/1000008.ssl_renegotiation_encrypted_ccs.rules",
   "tested": true,
   "attack_alerts": 237,
   "benign_alerts": 0
  },
  {
   "attack": "Mirai (telnet brute force)",
   "id": 1000009,
   "file": "rules/1000009.mirai_telnet_bruteforce_failures.rules",
   "tested": true,
   "attack_alerts": 6,
   "benign_alerts": 0
  },
  {
   "attack": "Mirai (telnet brute force, post-login)",
   "id": 1000015,
   "file": "rules/1000015.mirai_busybox_token.rules",
   "tested": true,
   "attack_alerts": 1,
   "benign_alerts": 0
  },
  {
   "attack": "Mirai (scanning 23/2323)",
   "id": 1000010,
   "file": "rules/1000010.mirai_telnet_scan.rules",
   "tested": true,
   "attack_alerts": 380,
   "benign_alerts": 0
  }
 ],
 "no_rule": [
  {
   "attack": "Video Injection",
   "reason": "injected RTP is well-formed; the signal is cross-packet SSRC/sequence/timestamp discontinuity and ARP poisoning, neither expressible in a Snort 3 rule"
  },
  {
   "attack": "ARP MitM",
   "reason": "ARP frames are not matchable by Snort 3 rules (arp_spoof inspector is snort.lua configuration with a static host table, not a rule)"
  },
  {
   "attack": "Active Wiretap",
   "reason": "transparent L2 bridge: packets are unchanged, only timing differs; no signature"
  }
 ],
 "version": "Snort 3.7.3.0 (snort-rule-generator/snort:3.7.3.0, image d3fd490660a5)"
}
```
