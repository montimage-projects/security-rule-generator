# Kitsune (NDSS 2018), Suricata 7 rules: rule-writer notes (issue #89)

Skill: `suricata-rule-generator` (unattended mode: no push, no PR, no issue). Engine: **Suricata 7.0.17** (`jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51`, `suricata.sh info` on lg-remote). Run date: 2026-12-02.

**Fairness.** The rules come from the attack descriptions in the task, the public source code and docs of the tools (nmap, SFuzz, Saddam, hping3, THC-SSL-DOS, Mirai) and RFCs, plus lab traces made on lg-remote. Nothing under `~/datasets/kitsune` and no Kitsune pcap, CSV or label was opened, listed or replayed. All lg-remote work stayed in `~/experiments/kitsune/lab-suricata`.

## Files

| What | Path (repo-relative) |
|---|---|
| All rules, one file (lints clean together) | `examples/2026-12-02-kitsune/evidence/replay/suricata.rules` (was `rules-suricata/kitsune.rules`) |
| One file per rule, with the Attack/Signal/Sources/References/Thresholds header | `examples/2026-12-02-kitsune/rules-suricata/<sid>.<name>.rules` |
| Lab image, generators, capture scripts, test script | `examples/2026-12-02-kitsune/lab/suricata/{Dockerfile,kitlab.py,run_lab.sh,run_lab_extra.sh,test_rules.sh}` |
| Ablation rules for the negative controls | `examples/2026-12-02-kitsune/lab/suricata/controls/ablation.rules` |
| Lab traces (snaplen 200), sha256 | `examples/2026-12-02-kitsune/lab/suricata/pcaps/*.pcap`, `pcaps/SHA256SUMS` |
| Truncation probe (global finding 1) | `examples/2026-12-02-kitsune/lab/suricata/truncation-probe/` |
| Full test output | `examples/2026-12-02-kitsune/lab/suricata/results/test_rules.out.txt` |

## Global findings

1. **In a 200-byte capture, Suricata 7 ignores every frame longer than 200 bytes on the wire, headers included.** When the IP total length is larger than the captured bytes, the IPv4 decoder raises `decoder.ipv4.trunc_pkt` and stops. The packet never reaches TCP/UDP decoding, so header-only rules (`flags`, `dsize`, port-only) cannot see it either. Probe (`truncation-probe/`, same pcap at full size and after `editcap -s 200`):
   - with the payload content at offset 0, sids 1 and 4 fired on the full pcap and gave 0 on the 200-byte copy;
   - a per-packet `udp dsize:>0` rule gave 2, then 1, and a `tcp flags:PA` rule gave 2, then 1;
   - only `decode-event:ipv4.trunc_pkt` matched the dropped frames.

   As a result, every rule here keys on frames of 200 bytes or less on the wire. The task's "payload within the first ~146 bytes" is not enough for Suricata: the whole frame must fit. Large requests, SSDP replies, RTP video and TLS key-exchange flights are invisible.
2. **Header-only rules with no per-packet keyword count once per flow** (the probe's `alert udp ... -> any 1900` gave 1 alert for 2 packets of one flow). The flood rules therefore use `flow:stateless`, `flags` or `content`.
3. **TLS `encryption-handling: default`** (stock suricata.yaml) disables plain `content` inspection after the handshake. The renegotiation rule therefore uses `flow:...,no_stream` (per-packet payload), which still matched in the lab.
4. **A `flowint` increment runs only after a rule fully matches.** A `flowint:x,+,1; flowint:x,>,N` pair in one rule never fires (tested: 0 alerts). The renegotiation rule is therefore a noalert helper (sid 1000022) plus a checker (sid 1000008).
5. **`byte_extract` from `ipv4.hdr` carries over into `tcp.hdr`** in 7.0.17. It linted and matched 57 of 57 Mirai SYNs, which enables the seq = destination-IP check.

## Lab method (all on lg-remote, Docker, isolated `--internal` network 192.168.77.0/24)

- **Camera** 192.168.77.10:
  - busybox httpd on 80, with `/cgi-bin/hi3510/*.cgi`;
  - telnet login service on 23 and 2323 (`kitlab.py telnetd`);
  - SSDP responder;
  - `openssl s_server -tls1 -cipher AES256-SHA@SECLEVEL=0 -client_renegotiation` on 443, to mimic a TLSv1 camera that accepts client renegotiation.
- **Second camera** .11 runs an SSDP responder (the second reflector). **DVR / benign client** is .5. **Attacker** is .66.
- **Capture:** a tcpdump sidecar in the camera's network namespace with `tcpdump -s 200`. The Mirai scan is captured in the attacker's namespace, because it targets random addresses. Every trace is snaplen 200 (`capinfos`: "file hdr: 200 bytes").
- **Real tools:** nmap 7.80 `-O`, hping3 3.0.0-alpha-2, OpenSSL 3.0.2 `s_client`/`s_server`.
- **Re-implemented from public source** (`kitlab.py`, functions cite file and line):
  - SFuzz `basic.http` test cases;
  - Saddam's SSDP mode (spoofed source via scapy 2.4.4);
  - Mirai `scanner.c` telnet login sequence and raw SYN layout.
  
  The session's permission checks refused the first image build, which cloned and built THC-SSL-DOS and SFuzz from their GitHub mirrors and set a system-wide OpenSSL config (MinProtocol TLSv1, `SECLEVEL=0`). The image actually used has only distribution packages; the legacy TLS options are per-command flags inside the isolated network. `openssl s_client` with repeated `R` (renegotiate) stands in for THC-SSL-DOS: the same client-initiated renegotiation, with the AES256-SHA cipher that thc-ssl-dos.c:144 sets.
- **Trace labels:** "lab capture (own Docker lab on lg-remote, not cyberlab)". For `mirai_scan-attack.pcap` and `ssdp_flood-attack.pcap` the packets are scapy-crafted and sent through a real interface, so they are labelled crafted.
- **Cyberlab** was not tried: there is no cyberlab on lg-remote, and the own Docker lab with real tools took less time. Without cyberlab provenance the skill's `test_rule.sh` provenance check cannot pass. The rules were therefore tested with `suricata.sh lint/replay/count` directly, and **every status is capped at PARTIAL**, as the skill requires.

Commands (on lg-remote):

```bash
cd ~/experiments/kitsune/lab-suricata
docker build -t kitlab-suricata:1 lab/                 # lab/Dockerfile
bash lab/run_lab.sh pcaps                              # captures the 14 main traces (about 4 min)
bash lab/run_lab_extra.sh pcaps                        # 2 look-alike benign traces (negative controls)
bash lab/test_rules.sh rules pcaps results             # lint each file + kitsune.rules, per-rule replay, cross-rule matrix
# test_rules.sh runs, per rule and trace:
S=~/workspace/montimage-projects/security-rule-generator-kitsune/skills/suricata-rule-generator/scripts
$S/suricata.sh lint --rules rules/<file>.rules
$S/suricata.sh replay --rules rules/<file>.rules --pcap pcaps/<trace>.pcap --out results/rule-<sid>-<role>
$S/suricata.sh count --alerts results/rule-<sid>-<role>/eve.json --sid <sid>
```

Lint: all 8 rule files and `kitsune.rules` (9 rules: 8 alerting + 1 noalert helper) print `lint PASS`.

**Cross-rule matrix** (`kitsune.rules` on all 16 traces): every attack trace raises only its own sid(s), and every benign trace raises nothing.
- os_scan-attack: 1000001 ×20, 1000021 ×5
- fuzzing-attack: 1000002 ×273
- ssdp_flood-attack: 1000006 ×260
- syn_dos-attack: 1000007 ×2840
- ssl_reneg-attack: 1000008 ×3
- mirai_brute-attack: 1000009 ×12
- mirai_scan-attack: 1000010 ×57
- syn_nooption-benign: none
- syn_burst-benign: none

## Negative controls (look-alike benign traces, `lab/run_lab_extra.sh`)

The plain benign traces alone do not show that the key conditions of 1000007 and 1000010 do any work, so two look-alike traces were added. They were captured with the same `-s 200` sidecar, after the main run; the main traces were not regenerated.

- `syn_nooption-benign.pcap`: hping3 no-option SYNs with a random seq: 200 to :23 and 20 to :2323 (5 ms apart), plus 30 to :80 at 10 per second.
  - `kitsune.rules`: **0** alerts.
  - Ablation (`controls/ablation.rules` sid 401 = 1000010 without the seq = daddr check): **220** alerts.
  - So the cross-buffer `byte_extract` comparison is what keeps 1000010 silent (global finding 5 holds).
- `syn_burst-benign.pcap`: 80 kernel connects to :80 within 13 ms (SYNs with options, doff 10).
  - `kitsune.rules`: **0** alerts.
  - Ablation (sid 402 = 1000007 without the no-option check): **40** alerts.
  - So the no-option condition is what keeps 1000007 silent on a burst of real clients.

## Per attack

### OS Scan (nmap): sid 1000001 (+ extra 1000021)
- **Rules:**
  - `1000001.nmap_os_probe_t3.rules`: `flow:stateless; flags:FSPU,CE;` matches the T3 probe, exactly SYN+FIN+PSH+URG.
  - `1000021.nmap_os_probe_ecn.rules`: `flags:SEC; window:3; tcp.hdr; byte_test:2,=,0xF7F5,18;` matches the ECN probe, which carries urgent pointer 0xF7F5 without URG.
- **Signal:** OS-detection probes whose flag combinations or header fields no real stack sends. One packet is enough, so there is no threshold.
- **Sources:** https://nmap.org/book/osdetect-methods.html (T2–T7 and ECN probe definitions). ATT&CK T1046 (https://attack.mitre.org/techniques/T1046/).
- **Lab:** `nmap -O -n -Pn -p 22,23,80 192.168.77.10`. attack: 1000001 = **20**, 1000021 = **5**. benign (HTTP browsing + telnet login): **0** and **0**.
  - 1000021 runs the same commands with `rules/1000021.nmap_os_probe_ecn.rules` and `--sid 1000021`.
- Exact commands (lg-remote, `cd ~/experiments/kitsune/lab-suricata`, `S=~/workspace/montimage-projects/security-rule-generator-kitsune/skills/suricata-rule-generator/scripts`):
  - `$S/suricata.sh replay --rules rules/1000001.nmap_os_probe_t3.rules --pcap pcaps/os_scan-attack.pcap --out results/rule-1000001-attack && $S/suricata.sh count --alerts results/rule-1000001-attack/eve.json --sid 1000001`
  - `$S/suricata.sh replay --rules rules/1000001.nmap_os_probe_t3.rules --pcap pcaps/os_scan-benign.pcap --out results/rule-1000001-benign && $S/suricata.sh count --alerts results/rule-1000001-benign/eve.json --sid 1000001`
- **Limits:** these rules catch only the OS-detection probes. The SYN port-scan part of the run is not alerted, by design, so the rules do not overlap with the SYN-flood rule. T3 ships with `nmap -O` and the Nmap OS-detection docs do not mark it optional.
- **Status:** PARTIAL (no cyberlab provenance).

### Fuzzing (SFuzz): sid 1000002
- **Rule:** `1000002.sfuzz_http_fuzzing.rules`: `alert http ...; http.request_line; pcre:"/%(?![0-9A-Fa-f]{2})|AREALLYBADSTRING|(?:\.\.\/){2}/";`
- **Signal:** the raw HTTP request line contains any of:
  - a malformed percent escape. RFC 3986 §2.1 requires `%` plus two hex digits, and SFuzz's format strings `%n`, `%s%s`, `%.1024d`, `%#123456x`, `%%20n` all break that rule;
  - the SFuzz literal `AREALLYBADSTRING`;
  - `../../` path traversal.

  Valid escapes (`%20s`, `%08x`) are deliberately not flagged: they are legal URL encodings and appear in benign traffic.
- **Sources:**
  - https://github.com/orgcandman/Simple-Fuzzer: `sfuzz-sample/basic.http`, `basic-fuzz-strings.list`, `http-etc-enumeration.list`;
  - https://www.rfc-editor.org/rfc/rfc3986#section-2.1.

  ATT&CK and CVE: none found (searched attack.mitre.org; fuzzing has no exact technique).
- **Thresholds:** none, one alert per request.
- **Lab:** 456 SFuzz test cases, one connection each. 377 request frames are 200 bytes or less, 79 are longer (truncated, so invisible). attack: **273** alerts. The remaining short cases are not suspicious by this rule, e.g. `null`, `-1`, `%20s`. benign (30 CGI requests with `%20`/`%28` escapes, User-Agent): **0**.
- Exact commands (lg-remote, `cd ~/experiments/kitsune/lab-suricata`, `S=~/workspace/montimage-projects/security-rule-generator-kitsune/skills/suricata-rule-generator/scripts`):
  - `$S/suricata.sh replay --rules rules/1000002.sfuzz_http_fuzzing.rules --pcap pcaps/fuzzing-attack.pcap --out results/rule-1000002-attack && $S/suricata.sh count --alerts results/rule-1000002-attack/eve.json --sid 1000002`
  - `$S/suricata.sh replay --rules rules/1000002.sfuzz_http_fuzzing.rules --pcap pcaps/fuzzing-benign.pcap --out results/rule-1000002-benign && $S/suricata.sh count --alerts results/rule-1000002-benign/eve.json --sid 1000002`
- **Status:** PARTIAL (no cyberlab provenance; SFuzz re-implemented, not the binary; long fuzz cases invisible in a 200-byte capture).

### Video Injection (Video Jack): no rule (1000003 unused)
Reason:
- The attack is a man-in-the-middle that swaps the RTP payload of a live video stream for a recorded clip. It is visible only as stream-level discontinuities: the RTP SSRC, sequence or timestamp jumps, or the content changes. Suricata 7 has no RTP parser or keyword and cannot compare fields across packets.
- RTP video packets are about 1,000–1,400 bytes, so in a 200-byte capture Suricata's decoder drops all of them (global finding 1).
- The MitM positioning is ARP-based (see ARP MitM).

### ARP MitM (Ettercap): no rule (1000004 unused)
Reason:
- Suricata 7 rules cannot match ARP. `suricata.sh keywords arp` returned `no keyword matches 'arp'` (exit 2), and rule headers support only ip/tcp/udp/icmp and app-layer protocols.
- The signal (unsolicited ARP replies, IP→MAC binding changes) is layer 2 only.
- ATT&CK T1557.002 (https://attack.mitre.org/techniques/T1557/002/).

### Active Wiretap (Raspberry Pi bridge): no rule (1000005 unused)
Reason: a transparent L2 bridge forwards frames unchanged, so it has no payload, header or protocol signature. The only trace is added latency or jitter, a timing feature that Suricata rules cannot express. Out of scope for signature detection.

### SSDP Flood (Saddam): sid 1000006
- **Rule:** `1000006.ssdp_msearch_flood.rules`: `alert udp any any -> any 1900 (content:"M-SEARCH * HTTP/1.1"; depth:19; detection_filter:track by_src, count 20, seconds 1;)`
- **Signal:** a burst of unicast M-SEARCH requests from one (spoofed) source to SSDP reflectors.
- **Sources:**
  - https://github.com/OffensivePython/Saddam: Saddam.py:69–70 payload, 182–188 spoofed send with a random source port;
  - UPnP Device Architecture 1.1;
  - ATT&CK T1498.002 (https://attack.mitre.org/techniques/T1498/002/).
- **Thresholds:** 20 per 1 s, by_src. Saddam sends hundreds per second; a control point's discovery burst sends a handful.
  - by_src points at the spoofed victim (the DVR), or at the attacker if the source is not spoofed.
  - A new random source port per packet did not stop `detection_filter` from accumulating.
- **Lab:** `kitlab.py ssdp-flood 192.168.77.5 192.168.77.10,192.168.77.11 600`: 300 M-SEARCH frames of 136 bytes reach the camera. attack: **260**. The 300 frames span more than 1 s, so the `detection_filter` window restarts once and the first 20 of each window are held back: 300 − 2×20 = 260. benign (3 multicast + 3 unicast M-SEARCH from the DVR, MX 1, with replies): **0**.
- Exact commands (lg-remote, `cd ~/experiments/kitsune/lab-suricata`, `S=~/workspace/montimage-projects/security-rule-generator-kitsune/skills/suricata-rule-generator/scripts`):
  - `$S/suricata.sh replay --rules rules/1000006.ssdp_msearch_flood.rules --pcap pcaps/ssdp_flood-attack.pcap --out results/rule-1000006-attack && $S/suricata.sh count --alerts results/rule-1000006-attack/eve.json --sid 1000006`
  - `$S/suricata.sh replay --rules rules/1000006.ssdp_msearch_flood.rules --pcap pcaps/ssdp_flood-benign.pcap --out results/rule-1000006-benign && $S/suricata.sh count --alerts results/rule-1000006-benign/eve.json --sid 1000006`
- **Not shipped:** a reply-flood rule (UDP from port 1900 to one host). The camera's `200 OK` replies are 271 bytes in the lab, so they are dropped from a 200-byte capture and such a rule gave nothing testable.
- **Status:** PARTIAL (crafted Saddam packets; no cyberlab provenance).

### SYN DoS (hping3): sid 1000007
- **Rule:** `1000007.hping3_syn_flood_web.rules`: `alert tcp any any -> any [80,81,443,8000,8080,8081,8443] (flow:stateless; flags:S,CE; tcp.hdr; byte_test:1,<,0x60,12; detection_filter:track by_dst, count 40, seconds 1;)`
- **Signal:** SYNs with no TCP options (data offset 5, as hping3 builds them; kernel SYNs always carry MSS/SACK/TS) to a web port, at 40 or more per second per destination.
- **Sources:** RFC 4987 (https://www.rfc-editor.org/rfc/rfc4987); hping3(8); TII-SSRC-23 bundle sid 1000001 (rate idea); ATT&CK T1499.001.
- **Thresholds:** 40 per 1 s, by_dst. The rule is limited to web ports so that an nmap scan, whose SYNs spread over many ports, does not count.
- **Lab:** `hping3 -S -p 80 -c 3000 -i u1000 192.168.77.10` (window 512, doff 5). attack: **2840**. benign (40 HTTP fetches): **0**.
- Exact commands (lg-remote, `cd ~/experiments/kitsune/lab-suricata`, `S=~/workspace/montimage-projects/security-rule-generator-kitsune/skills/suricata-rule-generator/scripts`):
  - `$S/suricata.sh replay --rules rules/1000007.hping3_syn_flood_web.rules --pcap pcaps/syn_dos-attack.pcap --out results/rule-1000007-attack && $S/suricata.sh count --alerts results/rule-1000007-attack/eve.json --sid 1000007`
  - `$S/suricata.sh replay --rules rules/1000007.hping3_syn_flood_web.rules --pcap pcaps/syn_dos-benign.pcap --out results/rule-1000007-benign && $S/suricata.sh count --alerts results/rule-1000007-benign/eve.json --sid 1000007`
- **Caveat:** if the Kitsune web server listens on a port outside the list, or the flood SYNs carry options, this rule misses them.
- **Status:** PARTIAL (no cyberlab provenance).

### SSL Renegotiation (THC-SSL-DOS): sid 1000008 (+ noalert helper 1000022)
- **Rules:** `1000008.tls_renegotiation_flood.rules`, a two-rule pair on `flow:to_server,established,no_stream; content:"|16 03|"; depth:2; byte_test:1,<=,3,2;`:
  - helper 1000022 does `flowint:kit_tls_hs,+,1; noalert;`;
  - checker 1000008 does `flowint:kit_tls_hs,>,4;`.
- **Signal:** more than 4 client-sent TLS handshake records (frames of 200 bytes or less) in one connection. A normal session has one or two; every renegotiation adds an encrypted ClientHello (171 bytes in the lab, so it stays visible). The key-exchange flight (333 bytes) is dropped by the 200-byte snap.
- **Sources:** https://github.com/BlackArch/thc-ssl-dos (src/thc-ssl-dos.c:144 cipher list, 282–298 renegotiation loop); RFC 5746; CVE-2011-1473; ATT&CK T1499.002.
- **Lab:** 3 `openssl s_client -tls1` connections sent 25 `R` commands each. The server completed 6, 1 and 1 renegotiations, so one connection had 7 visible handshake records. attack: **3** alerts (the 5th to 7th records of that connection). benign (5 normal TLS sessions with one GET each): **0**.
- Exact commands (lg-remote, `cd ~/experiments/kitsune/lab-suricata`, `S=~/workspace/montimage-projects/security-rule-generator-kitsune/skills/suricata-rule-generator/scripts`):
  - `$S/suricata.sh replay --rules rules/1000008.tls_renegotiation_flood.rules --pcap pcaps/ssl_reneg-attack.pcap --out results/rule-1000008-attack && $S/suricata.sh count --alerts results/rule-1000008-attack/eve.json --sid 1000008`
  - `$S/suricata.sh replay --rules rules/1000008.tls_renegotiation_flood.rules --pcap pcaps/ssl_reneg-benign.pcap --out results/rule-1000008-benign && $S/suricata.sh count --alerts results/rule-1000008-benign/eve.json --sid 1000008`
- **Status:** PARTIAL (no cyberlab provenance; OpenSSL s_client in place of the THC binary, whose build was refused).
- **Uncertainty:**
  - the alert count depends on the helper running before the checker on the same packet: an off-by-one in when the first alert fires;
  - TLS records of other versions (`|16 03 0x|`, x ≤ 3) also count.

### Mirai telnet credential brute force: sid 1000009
- **Rule:** `1000009.mirai_telnet_bruteforce.rules`: `alert tcp any any -> any [23,2323] (flow:to_server,established; content:"/bin/busybox MIRAI";)`
- **Signal:** Mirai's hard-coded busybox check. After every password, failed or not, scanner.c sends `enable`, `system`, `shell`, `sh` (each with a trailing NUL) and `/bin/busybox MIRAI`, because `consume_any_prompt` accepts any prompt. The string therefore appears once per login attempt.
- **Sources:** https://github.com/jgamblin/Mirai-Source-Code:
  - `mirai/bot/table.c:42–45` (XOR 0x22 decoded by script: `enable`, `system`, `shell`, `sh`, `/bin/busybox MIRAI`);
  - `scanner.c:462–600` (login state machine), `124–185` (62 default credentials).

  ATT&CK T1110.001.
- **Thresholds:** none, one alert per attempt.
- **Lab:** 12 attempts with the first 12 table credentials (11 on port 23, 1 on 2323). attack: **12**. benign (operator telnet login, uptime, ls, exit, twice): **0**.
- Exact commands (lg-remote, `cd ~/experiments/kitsune/lab-suricata`, `S=~/workspace/montimage-projects/security-rule-generator-kitsune/skills/suricata-rule-generator/scripts`):
  - `$S/suricata.sh replay --rules rules/1000009.mirai_telnet_bruteforce.rules --pcap pcaps/mirai_brute-attack.pcap --out results/rule-1000009-attack && $S/suricata.sh count --alerts results/rule-1000009-attack/eve.json --sid 1000009`
  - `$S/suricata.sh replay --rules rules/1000009.mirai_telnet_bruteforce.rules --pcap pcaps/mirai_brute-benign.pcap --out results/rule-1000009-benign && $S/suricata.sh count --alerts results/rule-1000009-benign/eve.json --sid 1000009`
- **Caveat:** Mirai variants that change the token (e.g. `/bin/busybox ECCHI`) are not covered.
- **Status:** PARTIAL (client re-implemented from scanner.c; no cyberlab provenance).

### Mirai scanning on 23/2323: sid 1000010
- **Rule:** `1000010.mirai_scan_seq_eq_dst.rules`: `alert tcp any any -> any [23,2323] (flow:stateless; flags:S; ipv4.hdr; byte_extract:4,16,kit_daddr; tcp.hdr; byte_test:4,=,kit_daddr,4; byte_test:1,<,0x60,12;)`
- **Signal:** a SYN with no options whose TCP sequence number equals the destination IPv4 address. scanner.c:225 sets `tcph->seq = iph->daddr`, and line 270 checks replies against it.
- **Sources:** https://github.com/jgamblin/Mirai-Source-Code (`mirai/bot/scanner.c:111–121, 205–231, 270`); ATT&CK T1046.
- **Thresholds:** none, one packet carries the fingerprint (a chance match is 1 in 2^32).
- **Lab:** `kitlab.py mirai-scan 192.168.77 400`, of which 57 SYNs were captured in the attacker namespace (the rest were lost to ARP resolution of absent hosts). attack: **57** (57 of 57). benign (3 telnet logins + 3 `nc -z` to 2323, kernel SYNs with options): **0**.
- Exact commands (lg-remote, `cd ~/experiments/kitsune/lab-suricata`, `S=~/workspace/montimage-projects/security-rule-generator-kitsune/skills/suricata-rule-generator/scripts`):
  - `$S/suricata.sh replay --rules rules/1000010.mirai_scan_seq_eq_dst.rules --pcap pcaps/mirai_scan-attack.pcap --out results/rule-1000010-attack && $S/suricata.sh count --alerts results/rule-1000010-attack/eve.json --sid 1000010`
  - `$S/suricata.sh replay --rules rules/1000010.mirai_scan_seq_eq_dst.rules --pcap pcaps/mirai_scan-benign.pcap --out results/rule-1000010-benign && $S/suricata.sh count --alerts results/rule-1000010-benign/eve.json --sid 1000010`
- **Status:** PARTIAL (crafted packets; no cyberlab provenance).

## Unattended questions (recommended answer taken)

1. *No cyberlab on lg-remote: clone and use it, or build own lab?* → Own isolated Docker lab with real tools where available, traces labelled as such, status capped at PARTIAL. (WORKAROUND: accept)
2. *test_rule.sh needs cyberlab provenance sidecars: write sidecars by hand?* → No. Run `suricata.sh lint/replay/count` directly and report it. (accept)
3. *THC-SSL-DOS / SFuzz binaries could not be built in the lab: the build that cloned them and set a system-wide TLS 1.0 / `SECLEVEL=0` config was refused by the permission checks?* → Use `openssl s_client` renegotiation (same mechanism) and a SFuzz re-implementation from its public test files. (accept)
4. *OS Scan: alert on the SYN port-scan part too?* → No. Keep the rules to the OS-detection probes, so they do not overlap with SYN DoS. (accept)
5. *SSDP: also ship a reply-flood rule?* → No. The replies are larger than 200 bytes and invisible to Suricata in this capture, so the rule cannot be tested. (accept)
6. *SYN DoS: which ports?* → Common camera web ports [80,81,443,8000,8080,8081,8443]. ASSUMED, because the Kitsune camera port is unknown and the dataset was not consulted. (accept)
7. *SSL renegotiation threshold?* → `flowint > 4` per connection (about 3 or more renegotiations visible). (accept)
8. *Video Injection, ARP MitM, Active Wiretap?* → No rule, with the reasons above. (accept)
9. *Open a PR or issue comment?* → No (unattended). Files left uncommitted.

## Summary

```json
{"engine":"Suricata","rules":[
 {"attack":"OS Scan","id":1000001,"file":"rules-suricata/1000001.nmap_os_probe_t3.rules","tested":true,"attack_alerts":20,"benign_alerts":0},
 {"attack":"OS Scan (ECN probe, extra)","id":1000021,"file":"rules-suricata/1000021.nmap_os_probe_ecn.rules","tested":true,"attack_alerts":5,"benign_alerts":0},
 {"attack":"Fuzzing","id":1000002,"file":"rules-suricata/1000002.sfuzz_http_fuzzing.rules","tested":true,"attack_alerts":273,"benign_alerts":0},
 {"attack":"SSDP Flood","id":1000006,"file":"rules-suricata/1000006.ssdp_msearch_flood.rules","tested":true,"attack_alerts":260,"benign_alerts":0},
 {"attack":"SYN DoS","id":1000007,"file":"rules-suricata/1000007.hping3_syn_flood_web.rules","tested":true,"attack_alerts":2840,"benign_alerts":0},
 {"attack":"SSL Renegotiation","id":1000008,"file":"rules-suricata/1000008.tls_renegotiation_flood.rules","tested":true,"attack_alerts":3,"benign_alerts":0},
 {"attack":"Mirai telnet credential brute force","id":1000009,"file":"rules-suricata/1000009.mirai_telnet_bruteforce.rules","tested":true,"attack_alerts":12,"benign_alerts":0},
 {"attack":"Mirai scanning on 23/2323","id":1000010,"file":"rules-suricata/1000010.mirai_scan_seq_eq_dst.rules","tested":true,"attack_alerts":57,"benign_alerts":0}],
 "no_rule":[
 {"attack":"Video Injection","reason":"RTP payload swap is visible only as cross-packet stream discontinuities (no RTP keyword, no cross-packet compare in Suricata 7); RTP frames exceed 200 bytes and are dropped by the decoder in a 200-byte capture"},
 {"attack":"ARP MitM","reason":"Suricata 7 rules cannot match ARP (suricata.sh keywords arp: no keyword matches)"},
 {"attack":"Active Wiretap","reason":"transparent L2 bridge, timing-only, no signature"}],
 "version":"7.0.17"}
```
