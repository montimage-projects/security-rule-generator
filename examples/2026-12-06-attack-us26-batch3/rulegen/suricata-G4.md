# suricata-G4 - issue #91 batch 3 (ATT&CK US26) rule-generation bundle

- **Engine:** Suricata 7.0.17 (image jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51, id 0b51818c4e0a), via skills/suricata-rule-generator/scripts (pinned, Docker-only).
- **Skill:** suricata-rule-generator v1.9.0, run **unattended** (each design/approval gate took the recommended answer, recorded here; no git commands, no PR).
- **Where:** every engine and container run happened on the DGX (dgx-spark-remote, Ubuntu arm64) under `~/experiments/attack-us26-b3/rulegen/suricata-G4/` (SRG clone at d6b1d86). Nothing ran on the Mac except fetching pages (curl, fetch_intel.py) and check_attack_signal.py.
- **Date:** 2026-12-06.
- **Overall status:** 8 rules written for 8 of the 12 G4 captures (sids 1092590–1092597, plus noalert helper 1092598). Every rule gives `RESULT PASS` in test_rule.sh (attack ≥ 1 alert, 0 on its same-protocol benign traces and on **all 8** benign-noise traces passed as `--benign`). 4 SSH captures have no rule (no defensible signal; see below). One rule (1092597, T1200) is **presence-only**.
- **Dataset labelling:** unknown — no paper or dataset documentation was given to this writer (fairness rule) → packet signatures (per-packet/per-command alerts; count rules use `detection_filter` so every packet past the count alerts).

## Fairness statement
- **Given:** the 12 G4 technique ids and their capture metadata lines (group, capture, tactic, technique, sub, origin, attack, protocol, tool), the batch brief, and the G4 lab README.
- **Looked at:** ATT&CK pages for T1018, T1602.001, T1011, T1542.005, T1105, T1570, T1568.001, T1001.002, T1021.004, T1200, T1599.001 and CAPEC-292/150/300/440 (fetch_intel.py, this run); ET Open Suricata 7.0.3 emerging-scan/snmp/tftp/ftp/dns.rules (fetched this run); nmap.org SYN-scan page and nmap source (scan_engine_raw.cc, tcpip.cc, scan_engine.cc); Metasploit 6.4.0 snmp_enum.rb and ftp_server.rb; RFC 959, 1157, 1350; OpenBSD nc(1); Dropbear home page; Suricata 7.0.17 docs (ssh, snmp, ftp, app-layer, header keywords). Traffic: only the batch-3 G4 lab traces, other batch-3 groups' lab traces (as negatives), batch-2 refresh traces (samba-ad, forced-auth, loic) and the benign-noise set.
- **Fetch failures (not cited):** ET emerging-policy.rules (404), honeynet.org fast-flux paper (404), a Cisco 2960-X TFTP config page (403).
- **Not touched:** nothing under ~/datasets/, no US26 or CSE-CIC-IDS2018 pcap/CSV, no paper per-technique tables, no other writer's rule content. **Disclosure:** I listed the *names* in `~/experiments/attack-us26-b3/rulegen/suricata-G3/` once (directory listing only, nothing opened). My first copy of rules to the DGX used the glob `rules-suricata/10925*.rules`, which also copied eight G3 Suricata rule files (sids 1092520–1092528) into my DGX `rules/` dir. I did not open them; they were loaded in the first cross-trace matrix replay. I then deleted them from my DGX `rules/` dir and re-ran the matrix, which wipes `evidence/matrix/`; no `rules.rules` copy under `evidence/` holds a G3 sid any more (checked by grep). The matrix results below come from the clean re-run. My rules were not changed because of that run.

## Lab method and provenance
All attack and benign traces are the batch-3 G4 lab traces (`~/experiments/attack-us26-b3/traces/attack-us26-b3-g4-*`, docs in `lab/shared/G4/README.md`), built with cyberlab on an isolated `198.51.100.128/27` bridge. Labels: **real** = the real open-source tool on both ends; **reimplementation** = a Metasploit module re-coded from its 6.4.0 source (snmp_enum client, auxiliary/server/ftp server) against a real peer. No crafted traces were needed and no extra traces were generated (`lab/suricata/G4/` not created). Benign-noise traces were used from `~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/` (that lab's `out/` has the `verify.json` test_rule.sh needs); their sha256s are identical to the copies in `~/experiments/attack-us26-b2/refresh/traces/benign-noise/` (checked). No rule uses `$HOME_NET`/`$EXTERNAL_NET`, so every trace was replayed with HOME_NET=any, EXTERNAL_NET=any (no HOME_NET 198.51.100.160/28 override was needed). Checksum mode: none (`-k none`, test_rule.sh default).

## Per-technique result

Benign alerts = sum over the listed same-protocol benign traces **and** the 8 benign-noise traces (browser-cdn-burst, dns, internet-scan, rdp, smb, tls-retry-reset, tls-retry-reset-nat, win-keepalive), all passed as `--benign`. Counts identical in iterations 1/2 and 3.

| Capture | Rule | Attack trace (provenance, sha256) | Attack alerts | Benign traces | Benign alerts | Gate |
|---|---|---|---|---|---|---|
| T1018-Remote_System_Discovery-TCP | 1092590 | scan/nmap-scan (real nmap 7.94SVN, 5f91ee7b2d2d) | 80 | scan-benign + 8 BN | 0 | PASS |
| T1602.001-Data_from_Configuration_Repository-SNMP | 1092591 | snmp/snmp-enum (reimpl. snmp_enum vs real net-snmp, b1e74242f29d) | 112 | snmp-nms, snmp-nms-public (hard negative) + 8 BN | 0 | PASS |
| T1011-Exfiltration_Over_Other_Network_Medium-TCP | 1092592 (+ helper 1092598) | ncexfil/nc-exfil (real netcat-openbsd, aa1effce0dba) | 1 | http-8080, nmap-scan, scan-benign + 8 BN | 0 | PASS |
| T1542.005-Pre-OS_Boot-TFTP | 1092593 | tftp/tftp-os-image (53757fbeb203) and tftp-os-upload (c194c1d03353), real tftp-hpa | 1 + 1 | tftp-config + 8 BN | 0 | PASS |
| T1105-Ingress_Tool_Transfer-FTP | 1092594 | ftp/ftp-c2-download (reimpl. msf FTP server + real tnftp, 8cbf359a84da) | 1 | ftp-benign + 8 BN | 0 | PASS |
| T1570-Lateral_Tool_Transfer-FTP | 1092595 | ftp/ftp-lateral-upload (25d9d36a8d9e) and ftp-lateral-download (b2705304d26c), real vsftpd + tnftp | 1 + 1 | ftp-benign + 8 BN | 0 | PASS |
| T1568.001-Dynamic_Resolution-DNS | 1092596 | dns/dns-fastflux (real BIND 9.18.39 + dig, f64946f956ac) | 13 (of 15 answers; --min-alerts 5) | dns-benign, scan-benign + 8 BN | 0 | PASS |
| T1001.002-Data_Obfuscation-SSH | no rule | ssh/scp-stego-jpg (real OpenSSH + steghide) | — | — | — | no rule |
| T1021.004-Remote_Services-SSH | no rule | ssh/ssh-session (real OpenSSH) | — | — | — | no rule |
| T1200-Hardware_Additions-SSH | 1092597 (presence-only) | ssh/ssh-hw-addition (real Dropbear 2022.83, 9aa42f128b70) | 1 | ssh-benign, ssh-session, scp-benign, nmap-scan + 8 BN | 0 | PASS |
| T1599.001-Network_Boundary_Bridging-SSH1 | no rule | ssh/ssh-iptables-1 (real OpenSSH) | — | — | — | no rule |
| T1599.001-Network_Boundary_Bridging-SSH2 | no rule | ssh/ssh-iptables-2 (real OpenSSH) | — | — | — | no rule |

**FPR (lab):** 0 alerts from every rule on every benign trace, including all 8 benign-noise scenarios.

### Cross-trace matrix (all 8 rules loaded together, every trace once)
Replayed on all 24 G4 traces, all other batch-3 lab traces (caldera-http, g3-faketls, g3-http-c2, g3-tls-c2, g3-xmrig-stratum, http-delivery, samba-ad, smtp-delivery) and the batch-2 refresh traces (benign-noise, forced-auth, loic, samba-ad): 85 pcaps (`wc -l evidence/matrix.tsv`), re-run after the cleanup below with only my 8 rule files loaded. My sids alerted **only** on: nmap-scan (1092590: 80), snmp-enum (1092591: 112), nc-exfil (1092592: 1), tftp-os-image and tftp-os-upload (1092593: 1 each), dns-fastflux (1092596: 13), ssh-hw-addition (1092597: 1), and the FTP attack traces: ftp-c2-download (1092594: 1, 1092595: 1), ftp-lateral-download (1092594: 1, 1092595: 1), ftp-lateral-upload (1092595: 1). Zero alerts on every benign trace and on every other group's trace. **Cross-alerts:** the T1105 and T1570 rules both fire on each other's download trace (`RETR tool.exe` in both); see the two rule sections. nmap-sweep (ARP only) gives 0 for every rule.

### Capture profiles (`--profiles rule-test`, traces from the lab `out/` dirs)
All 8 rules `RESULT PASS`: the checksum-bad and pcapng copies give the same verdict as the original in both modes. NOTE for 1092592, 1092594, 1092595, 1092597: in Suricata's default `checksum-checks: auto` mode the original lab traces (nc-exfil, ftp-c2-download, ftp-lateral-upload/download, ssh-hw-addition) give 0 alerts because the lab capture carries offloaded (bad) TCP checksums; with `-k none` they alert. The evaluation must replay with `-k none` (as the batch harness does).

## How tested (exact commands, on the DGX)
```
. ~/experiments/attack-us26-b3/rulegen/suricata-G4/paths.env   # env.sh + WORK, S=$SRG/skills/suricata-rule-generator/scripts, T=$B3/traces, BN=b2 refresh labs/benign-noise/out
# per rule (example 1092591):
$S/test_rule.sh --rule rules/1092591.T1602.001-Data_from_Configuration_Repository-SNMP.rules --sid 1092591 \
  --attack $T/attack-us26-b3-g4-snmp/snmp-enum.pcap \
  --benign $T/attack-us26-b3-g4-snmp/snmp-nms.pcap --benign $T/attack-us26-b3-g4-snmp/snmp-nms-public.pcap \
  --benign $BN/{browser-cdn-burst,dns,internet-scan,rdp,smb,tls-retry-reset,tls-retry-reset-nat,win-keepalive}.pcap \
  --evidence evidence/iter-3/1092591
```
Scripts: `run.sh` (all 8 test_rule.sh runs), `matrix.sh` (cross-trace replay, `evidence/matrix.tsv`), `prof.sh` (profiles). Logs: `evidence/run1.log` (iteration 1: 1092592 and 1092595 FAILed attack), `evidence/run2.log` (fixed, PASS), `evidence/run3.log` (all 8, PASS), iteration 4 for 1092590 after a comment-only Sources edit (PASS, 80 alerts), `evidence/profiles.log`, `evidence/iter-*/<sid>/summary.txt`.

Iterations: 1092592 iteration 1 used `app-layer-protocol:!http`; Suricata never assigned a protocol to the netcat flow (`!http` and `failed` both stayed false, checked in a debug replay), so it was replaced by a noalert flowbit helper (sid 1092598) marking flows that start with an HTTP request line. 1092595 iteration 1 was pcre-only on an `alert ftp` header and never fired; adding `content:" "; offset:4; depth:1` put it on the FTP stream. No rule was changed after seeing a benign alert (there were none).

Rule files (sha256):
```
8ea9885b4843dbed62d030ca4c3766240dfa85417b3fb8de1b69250cf767ba8a  1092590.T1018-Remote_System_Discovery-TCP.rules
b2f0572488a2318d31fcef993b4ec964e1329b1bdb8d5e9c31427a6d99eb5253  1092591.T1602.001-Data_from_Configuration_Repository-SNMP.rules
77c89c5cef5ea3bf8aa1273f0b2b389ac0754b0d94b5dc53e99c369c7d226553  1092592.T1011-Exfiltration_Over_Other_Network_Medium-TCP.rules
8de65e2525e32be83b84809abd5d4969662e15c90d5a13788af0dc35f168fa4d  1092593.T1542.005-Pre-OS_Boot-TFTP.rules
eef09d532136d362cf89e5fca68c11ba78b69d392a6d6d764180e59dfb0e9e45  1092594.T1105-Ingress_Tool_Transfer-FTP.rules
47d1216524d5c720871d19e3902bceddc1c29d534ba269d69c6046b889a53ae1  1092595.T1570-Lateral_Tool_Transfer-FTP.rules
632303614442377d4bb8f7b7f5a521416c54498241be3aa184a83a3629592997  1092596.T1568.001-Dynamic_Resolution-DNS.rules
76632f624f5621179336151b0b02b9b3912451c824598e96e30b8c0bf2b1e448  1092597.T1200-Hardware_Additions-SSH.rules
```

## How the attack works and how the rule detects it

### Rule 1092590 — T1018 Remote System Discovery (nmap SYN/service scan)

**Attack.** The attacker runs nmap from a host inside the network (`-sS -sV --top-ports 100`). nmap writes raw TCP SYN packets to many ports of each target, marks a port open when a SYN/ACK comes back and closed on RST, then sends service probes to the open ports. The result is a map of live systems and their services for lateral movement.

**Signal.** TCP, scanner to target: SYN packets (no ACK) with TCP window 1024 and a 24-byte TCP header whose only option is MSS (`02 04 ...`), more than 20 from one source address within 30 s. It is distinctive because Linux, Windows and macOS stacks open connections with windows of 64240/65535 and a 40-byte header (MSS, SACK-permitted, timestamps, window scale), as the benign-noise and scan-benign SYNs show. nmap's raw-socket SYN probe is built by `build_tcp_raw` with window 0, which tcpip.cc turns into `htons(1024)`, and with `TCP_SYN_PROBE_OPTIONS "\x02\x04\x05\xb4"` (MSS 1460 only, nmap.h); the lab trace shows exactly that. ET Open sid 2009582 keys on the same window value (its separate window-2048 rule, sid 2000537, targets older nmap releases).

**Rule logic.** `alert tcp any any -> any any`, `flow:stateless; flags:S,12; ack:0; window:1024`, then the `tcp.hdr` sticky buffer with `content:"|02 04|"; offset:20; depth:2; bsize:24` (header is exactly 24 bytes with MSS first), and `detection_filter:track by_src, count 20, seconds 30`, so it alerts on every such SYN after the 20th from that source in 30 s. No address variables are used.

**Look-alikes.** Other raw-packet scanners (masscan, zmap, Metasploit portscan/syn) may use similar windows; they are also scanning, so an alert is appropriate. A connect scan (`nmap -sT`) uses the OS stack and is not seen. Ordinary clients and the benign-noise `internet-scan` (OS-stack SYNs to 23/445, window 64240, full options) gave 0 alerts.

**Evasions.** `nmap -sT`, older nmap builds that used window 2048 (ET sid 2000537), a custom `--win` value or `--ip-options`/extra TCP options, or a slower scan than 20 SYNs per 30 s (`-T0/-T1`, `--scan-delay`) evade the rule. The ARP-only ping sweep (`nmap -sn` on the local segment, lab mode `nmap-sweep`) is invisible to Suricata rules: Suricata does not run signatures on ARP.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1018/ — Remote System Discovery; https://nmap.org/book/synscan.html — how the TCP SYN scan works; https://raw.githubusercontent.com/nmap/nmap/master/tcpip.cc — default window 1024 in build_tcp_raw; https://raw.githubusercontent.com/nmap/nmap/master/nmap.h — TCP_SYN_PROBE_OPTIONS (MSS 1460 only).
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-scan.rules — ET SCAN NMAP -sS window 1024 (sid 2009582) keys on window 1024 SYNs.

**References.**
- ATT&CK: T1018 https://attack.mitre.org/techniques/T1018/ — Remote System Discovery
- CAPEC: CAPEC-300 https://capec.mitre.org/data/definitions/300.html — Port Scanning
- CVE: none found — searched: attack.mitre.org T1018, nmap.org SYN scan page, ET Open emerging-scan.rules (a port scan exploits no vulnerability)

### Rule 1092591 — T1602.001 Data from Configuration Repository: SNMP (MIB dump)

**Attack.** The attacker runs Metasploit's `auxiliary/scanner/snmp/snmp_enum` against a network device with the default read community `public`. The module sends GetRequests for system objects (sysName, sysDescr, sysContact...) and then walks tables (interfaces, routes, TCP/UDP listeners, installed software) by sending GetNext requests over and over until each table ends, collecting the device's configuration and inventory.

**Signal.** SNMP over UDP, manager to agent (port 161): GetNext-Request PDUs (`snmp.pdu_type` 1) whose community string is exactly `public`, more than 10 from one source within 60 s. It is distinctive because NMS polling reads known OIDs with Get (the lab's `snmp-nms` and `snmp-nms-public` traces: 5 Gets each, no GetNext), and production NMSs normally use a non-default community, whereas a MIB dump is a burst of GetNext requests and snmp_enum uses `public` by default.

**Rule logic.** `alert snmp any any -> any any` on the SNMP parser: `snmp.pdu_type:1`, `snmp.community; content:"public"; bsize:6` (exact community), `detection_filter:track by_src, count 10, seconds 60`; every GetNext after the 10th from that source in 60 s alerts.

**Look-alikes.** An administrator running `snmpwalk -c public` or an NMS discovering a device with the default community produces the same traffic and alerts (true policy violation, but not malicious). The hard negative `snmp-nms-public` (v1, community `public`, Get polling) gave 0 alerts.

**Evasions.** A non-default community (guessed or stolen), SNMPv3, GetBulk walks (pdu_type 5) instead of GetNext, or fewer than 11 GetNext requests per minute evade the rule.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1602/001/ — SNMP (MIB Dump); https://raw.githubusercontent.com/rapid7/metasploit-framework/6.4.0/modules/auxiliary/scanner/snmp/snmp_enum.rb — the module's default community `public` and its `snmp.walk` calls.
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-snmp.rules — GPL SNMP public access udp (sid 2101411) flags the default community.

**References.**
- ATT&CK: T1602.001 https://attack.mitre.org/techniques/T1602/001/ — Data from Configuration Repository: SNMP (MIB Dump)
- CAPEC: CAPEC-150 https://capec.mitre.org/data/definitions/150.html — Collect Data from Common Resource Locations
- CVE: none found — searched: attack.mitre.org T1602.001, snmp_enum.rb, ET Open emerging-snmp.rules (default-community reads exploit no specific CVE)

### Rule 1092592 — T1011 Exfiltration Over Other Network Medium (netcat to TCP 8080)

**Attack.** On the compromised host the attacker pipes a plaintext file into netcat (`nc -N <server> 8080 < secret.txt`). netcat opens a TCP connection to the attacker's listener (`nc -l -p 8080`) and writes the file's bytes as they are, with no application protocol, then closes. The capture's protocol column is TCP, so the rule targets this raw TCP leg; the "other medium" (Wi-Fi, cellular) of the ATT&CK description is not visible on a wired capture.

**Signal.** TCP to port 8080, client to server: an established-flow segment of more than 512 bytes whose first 64 bytes are printable ASCII (text), that is not an HTTP request line, contains no `HTTP/1.`, and belongs to a flow in which no HTTP request line was seen. It is distinctive because port 8080 normally carries HTTP (proxies, application servers), whose client data starts with a method and a version; a bulk plaintext upload with no framing is what netcat or a similar raw socket tool sends.

**Rule logic.** A `noalert` helper (sid 1092598) sets flowbit `us26.g4.t1011.http` on any 8080 flow whose client segment starts with an HTTP method. The alerting rule: `alert tcp any any -> any 8080`, `flow:established,to_server; flowbits:isnotset,us26.g4.t1011.http; dsize:>512; content:!"HTTP/1."; pcre:"/^[\x09\x0a\x0d\x20-\x7e]{64}/"` and a negated pcre for HTTP methods. It alerts on the segment carrying the data (one alert for the lab's single 2221-byte segment). `app-layer-protocol:!http` and `app-layer-protocol:failed` were tried first and never matched this flow (Suricata leaves its protocol unknown), so the helper flowbit replaced them.

**Look-alikes.** Other plaintext non-HTTP protocols that operators run on 8080 (some admin consoles, custom line protocols) can alert. HTTP on 8080 (lab `http-8080`, curl GETs) and all benign-noise traffic gave 0 alerts. An HTTP POST body is meant to be excluded because its flow already carried a request line: the helper was checked in a debug replay without `noalert` (3 hits on the 3 GETs of `http-8080`, 0 on `nc-exfil`), but no trace with a >512-byte POST body to 8080 exists, so the POST exclusion is **UNTESTED**.

**Evasions.** Encrypting or compressing the file (`nc` with `openssl`/gzip, binary data), sending it to any other port, splitting it into segments under 513 bytes, or wrapping it in an HTTP POST evade the rule. It does not see exfiltration over non-IP media at all.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1011/ — Exfiltration Over Other Network Medium; https://man.openbsd.org/nc.1 — netcat writes standard input raw to the TCP connection (`-N` closes after EOF).
- Detection: none found — searched: ET Open emerging-scan.rules, emerging-policy.rules (fetch returned 404), ATT&CK T1011 detection notes

**References.**
- ATT&CK: T1011 https://attack.mitre.org/techniques/T1011/ — Exfiltration Over Other Network Medium
- CAPEC: none found — searched: CAPEC STIX bundle mapping for T1011 (fetch_intel.py --capec)
- CVE: none found — searched: attack.mitre.org T1011, netcat manual (no vulnerability is used)

### Rule 1092593 — T1542.005 Pre-OS Boot: TFTP Boot (rogue TFTP server, OS image)

**Attack.** The attacker points a network device's boot configuration at a TFTP server it controls (here modelled as an attacker-run server; the SSH step that changes the device config is not in a TFTP capture). When the device netboots it sends a TFTP read request for its OS image and loads the modified image the rogue server returns; the attacker may also write the image to the server with a TFTP put.

**Signal.** TFTP over UDP port 69, client to server: a read request (opcode 1) or write request (opcode 2) whose filename ends in an OS or firmware image extension (`.bin`, `.img`, `.pkg`, `.tar`, `.tgz`, `.iso`) with transfer mode `octet`. It is distinctive because day-to-day TFTP traffic is configuration files in netascii (the lab's `tftp-config`: `startup-config.txt`, netascii) and small boot loaders, while an OS-image transfer is a rare boot or upgrade event that ATT&CK names as the abuse point.

**Rule logic.** `alert udp any any -> any 69`, fast pattern `content:"octet|00|"; nocase`, then `pcre:"/^\x00[\x01\x02][^\x00]{1,255}\.(?:bin|img|pkg|tar|tgz|iso)\x00octet\x00/i"` anchored at the start of the request (opcode, filename, NUL, mode). One alert per request: 1 on each attack trace (RRQ and WRQ modes).

**Look-alikes.** Legitimate netboots and IOS upgrades from the real management server request the same kind of file and alert; the rule cannot tell a rogue server from the approved one without a list of approved servers (which a deployment could add as an address variable). PXE boot loaders (`pxelinux.0`, `.efi`) do not match; a PXE `initrd.img` would.

**Evasions.** An image name without one of the listed extensions, netascii mode, TFTP on a non-standard port, or delivering the image over HTTP/FTP/SCP instead evade the rule.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1542/005/ — TFTP Boot; https://www.rfc-editor.org/rfc/rfc1350.txt — TFTP RRQ/WRQ packet layout (opcode, filename, 0, mode, 0).
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-tftp.rules — GPL TFTP Get/Put rules key on the same opcode at depth 2.

**References.**
- ATT&CK: T1542.005 https://attack.mitre.org/techniques/T1542/005/ — Pre-OS Boot: TFTP Boot
- CAPEC: none found — searched: CAPEC STIX bundle mapping for T1542.005 (fetch_intel.py --capec)
- CVE: none found — searched: attack.mitre.org T1542.005, RFC 1350, ET Open emerging-tftp.rules

### Rule 1092594 — T1105 Ingress Tool Transfer (FTP download from a Metasploit FTP server)

**Attack.** The attacker runs Metasploit's `auxiliary/server/ftp` as a C2 file server. From the compromised host an FTP client logs in, lists the directory and downloads the tool with `RETR tool.exe`; the executable arrives on the passive data connection.

**Signal.** FTP control channel (TCP 21), client to server: a `RETR` command whose file name ends in an executable or script extension (`.exe`, `.dll`, `.scr`, `.ps1`, `.bat`, `.msi`, `.sys`, `.vbs`, `.hta`, `.elf`, `.sh`). It is distinctive because cleartext FTP in a business network moves reports, archives and data files (lab `ftp-benign`: LIST, `RETR report-2025-q1.txt`, `STOR notes-upload.txt`), and fetching executables over FTP is rare.

**Rule logic.** `alert ftp any any -> any any`, `flow:established,to_server; content:"RETR"; nocase; depth:4` and `pcre:"/^RETR\s+[^\r\n]*\.(?:exe|dll|scr|ps1|bat|msi|sys|vbs|hta|elf|sh)\s*\r?\n/i"`. One alert per command line.

**Look-alikes.** Software distribution or admin downloads of installers over FTP alert. The rule does not separate an external C2 server from an internal one: it also fires on the T1570 lab's internal `RETR tool.exe` (`ftp-lateral-download`, 1 alert), because the two captures differ only in which host plays the server, and no address variable was used (the evaluation's HOME_NET is unknown). The Metasploit FTP server's reply texts (`220 FTP Server Ready`, `230 Login OK`) were not used: they are tool defaults, not the technique.

**Evasions.** Renaming the tool (`tool.dat`, no extension), FTPS/SFTP, another protocol (HTTP, SMB), or `RETR` with the name built over several commands evade the rule.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1105/ — Ingress Tool Transfer (names ftp as an alternate protocol); https://raw.githubusercontent.com/rapid7/metasploit-framework/6.4.0/lib/msf/core/exploit/remote/ftp_server.rb — the Metasploit FTP server mixin; https://www.rfc-editor.org/rfc/rfc959.txt — RETR/STOR command syntax.
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-ftp.rules — ET FTP Outbound Java Downloading jar over FTP (sid 2016688) matches `RETR` with an executable extension the same way.

**References.**
- ATT&CK: T1105 https://attack.mitre.org/techniques/T1105/ — Ingress Tool Transfer
- CAPEC: none found — searched: CAPEC STIX bundle mapping for T1105 (fetch_intel.py --capec)
- CVE: none found — searched: attack.mitre.org T1105, ftp_server.rb, ET Open emerging-ftp.rules

### Rule 1092595 — T1570 Lateral Tool Transfer (FTP between compromised hosts)

**Attack.** With one host compromised, the attacker copies a tool to another internal host over its FTP service: `STOR lateral_tool.exe` pushes it to the peer, or `RETR tool.exe` pulls it from a host where it was staged. The capture's tool is Metasploit; its FTP server refuses STOR, so the lab used a real vsftpd host for both directions.

**Signal.** FTP control channel (TCP 21), client to server: a `STOR`, `APPE` or `RETR` command whose file name ends in an executable or script extension (same list as rule 1092594). It is distinctive for the same reason: routine FTP moves documents and data, not executables.

**Rule logic.** `alert ftp any any -> any any`, `flow:established,to_server; content:" "; offset:4; depth:1` (anchor that puts the rule on the FTP stream; a pcre-only version gave 0 alerts) and `pcre:"/^(?:STOR|APPE|RETR)\s+[^\r\n]*\.(?:exe|dll|scr|ps1|bat|msi|sys|vbs|hta|elf|sh)\s*\r?\n/i"`. One alert per command line.

**Look-alikes.** Admin uploads of installers to an FTP share alert. It also fires on the T1105 trace (`ftp-c2-download`, 1 alert): ingress and lateral transfers look the same on the wire and only the network position of the server separates them, which a rule without HOME_NET cannot express.

**Evasions.** Renamed or extension-less tools, FTPS/SFTP, SMB/admin shares (the more common lateral path), or HTTP evade the rule.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1570/ — Lateral Tool Transfer; https://www.rfc-editor.org/rfc/rfc959.txt — STOR/APPE/RETR command syntax.
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-ftp.rules — ET FTP Outbound Java Downloading jar over FTP (sid 2016688), the same executable-name match on FTP commands.

**References.**
- ATT&CK: T1570 https://attack.mitre.org/techniques/T1570/ — Lateral Tool Transfer
- CAPEC: none found — searched: CAPEC STIX bundle mapping for T1570 (fetch_intel.py --capec)
- CVE: none found — searched: attack.mitre.org T1570, RFC 959, ET Open emerging-ftp.rules

### Rule 1092596 — T1568.001 Dynamic Resolution: Fast Flux DNS

**Attack.** The C2 domain is hosted on a fast-flux zone: its authoritative server answers every query with several A records that have a very short TTL, and it swaps the address set every few seconds. Each lookup by the implant therefore returns new addresses, so blocking one C2 IP does not cut the channel (the Metasploit session to those addresses is not part of the lab).

**Signal.** DNS over UDP, server to client (source port 53): a response (QR bit set) with at least 5 answers that contains 5 consecutive compressed-name A records whose TTL is below 256 s, and the 3rd or later such response to the same client within 120 s. It is distinctive because normal answers carry one or two A records with TTLs of minutes to days (lab `dns-benign`: TTL 3600/86400; benign-noise `dns`: one A record, TTL 300), while the ATT&CK page describes many addresses with short TTLs resolved repeatedly. The 256 s bound is the rule's choice (high TTL byte zero), not taken from the lab's TTL of 30.

**Rule logic.** `alert udp any 53 -> any any`, `byte_test:1,&,0x80,2` (QR), `byte_test:2,>=,5,6` (ANCOUNT), fast pattern `content:"|00 01 00 01 00 00 00|"`, `pcre:"/(?:\xc0.\x00\x01\x00\x01\x00\x00\x00.\x00\x04.{4}){5}/s"` (5 back-to-back A/IN records with TTL < 256), `detection_filter:track by_dst, count 2, seconds 120`. Each lookup is its own flow, so state is tracked per client host, not per flow.

**Look-alikes.** CDN and cloud load-balancer names that return 5+ short-TTL A records (round-robin) look the same: Suricata cannot learn whether the address set keeps changing, so the rule does not separate CDN round-robin from flux. Repeated lookups of such a name within two minutes will alert.

**Evasions.** Returning fewer than 5 A records per answer, TTLs of 256 s or more, AAAA-only answers, DNS over TCP/TLS/HTTPS, uncompressed answer names, or querying less often than three times in 120 s evade the rule. Double-flux (rotating NS records) is not covered.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1568/001/ — Fast Flux DNS (multiple IPs, round robin, short TTL).
- Detection: https://attack.mitre.org/techniques/T1568/001/ — detection strategy DET0485 / AN1331: repeated resolutions where the same domain returns multiple IPs in a short time.

**References.**
- ATT&CK: T1568.001 https://attack.mitre.org/techniques/T1568/001/ — Dynamic Resolution: Fast Flux DNS
- CAPEC: none found — searched: CAPEC STIX bundle mapping for T1568.001 (fetch_intel.py --capec)
- CVE: none found — searched: attack.mitre.org T1568.001, ET Open emerging-dns.rules

### Rule 1092597 — T1200 Hardware Additions (SSH to an added device), presence-only

**Attack.** The attacker plugs a small device (implant board, rogue mini-PC) into the network. The device runs its own SSH server, and the attacker logs in to it over SSH and uses it as a foothold. The lab models the added hardware with an embedded Dropbear server; the reverse reading (the implant calling out) was not produced.

**Signal.** SSH, server to client: the server identification string (`SSH-2.0-dropbear_2022.83`) whose software field starts with `dropbear`. It is distinctive because enterprise hosts run OpenSSH or a vendor build (every other SSH trace in this group: OpenSSH_9.6p1), while Dropbear is the SSH server of embedded boards, routers and implants. **Presence-only:** it marks an embedded SSH server answering, not the attack act, and it depends on the lab's choice of Dropbear; an implant running OpenSSH would not be seen.

**Rule logic.** `alert ssh any any -> any any`, `flow:established,to_client; ssh.software; content:"dropbear"; nocase; startswith`. One alert per SSH session.

**Look-alikes.** Legitimate embedded devices (home routers, OpenWrt access points, some switches, NAS boxes) run Dropbear and alert on every admin login; the rule does not separate them from an added device. OpenSSH servers (`ssh-benign`, `ssh-session`, `scp-benign`, `nmap-scan`'s SSH probe) gave 0 alerts.

**Evasions.** Running OpenSSH (or changing the banner) on the implant, using another remote-access protocol, or an implant that only calls out evade the rule.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1200/ — Hardware Additions; https://matt.ucc.asn.au/dropbear/dropbear.html — Dropbear, a small SSH server for embedded environments.
- Detection: https://docs.suricata.io/en/suricata-7.0.17/rules/ssh-keywords.html — `ssh.software` matches the software part of the SSH identification string.

**References.**
- ATT&CK: T1200 https://attack.mitre.org/techniques/T1200/ — Hardware Additions
- CAPEC: CAPEC-440 https://capec.mitre.org/data/definitions/440.html — Hardware Integrity Attack
- CVE: none found — searched: attack.mitre.org T1200, Dropbear home page

## No-rule captures

All four are normal SSH-2 sessions from OpenSSH 9.6p1 to an OpenSSH 9.6p1 server. After the banners and key exchange everything is encrypted, and the lab's `ssh-benign` / `scp-benign` traces have the same banners, KEXINIT and similar sizes and timing (`scp-stego-jpg` and `scp-benign` differ by under 0.2 kB). A rule that fires on these captures would also fire on the benign SSH traces, so it could not pass the benign gate; a presence-only "SSH session" rule was considered and rejected for that reason.

- **T1021.004-Remote_Services-SSH.** *Attack:* the attacker logs in to another host with valid credentials over SSH and runs commands (id, hostname, uname, ls in the lab). *Why no rule:* the session itself is the technique, and an SSH login is indistinguishable from an administrator's login on the wire; distinguishing it needs host/flow novelty (first SSH between two hosts) or credentials context, which a single-trace Suricata signature cannot learn (feasibility.md, baseline = GAP).
- **T1001.002-Data_Obfuscation-SSH.** *Attack:* a fake secret is hidden with steghide inside a JPEG, and the image is copied with scp (Covenant/PowerShell legs not reproduced). *Why no rule:* the image travels inside the encrypted SSH channel; steganography is invisible even in cleartext without file analysis, and here the bytes are not visible at all.
- **T1599.001-Network_Boundary_Bridging-SSH1 / SSH2.** *Attack:* over an SSH exec channel (SSH1) or an interactive PTY (SSH2) the attacker changes iptables policy (FORWARD/OUTPUT ACCEPT, MASQUERADE) so internal traffic can leave. *Why no rule:* the iptables commands are encrypted; the NAT change could only be seen afterwards as new forwarded/translated traffic, which is not in these captures and would need a before/after baseline.
- **nmap-sweep mode of T1018** (ARP ping sweep): Suricata runs no signatures on ARP, so the rule covers only the TCP scan mode `nmap-scan`, which matches the capture's protocol column (TCP) and attack text ("Service and port discovery").

## Design choices taken unattended (recorded in place of approval questions)
- No address variables in any rule (the evaluation's HOME_NET is unknown; all lab hosts share one /27). Consequence: T1105 vs T1570 are not separated by network position.
- Thresholds chosen from the attack's nature, not from the evaluation data: T1018 20 SYNs/30 s by source; T1602.001 10 GetNext/60 s by source; T1568.001 3rd matching answer/120 s by client. These are far below the lab counts (100 SYNs, 100+ GetNext, 15 answers) and far above the benign traces (≤ 3 ports, 0 GetNext, single-A answers).
- T1602.001 restricted to community `public` (snmp_enum default) to keep NMS walks with a private community silent.
- T1011 targets the TCP 8080 leg named in the capture metadata; the non-wired "other medium" is not observable.
- T1542.005 matches RRQ and WRQ (both lab modes); extension list chosen from common network-OS image formats, not from the lab filename.
- T1200 kept as a named presence-only rule (embedded Dropbear server).
- CAPEC ids (CAPEC-300, CAPEC-150, CAPEC-440) were kept on the page title and the MITRE technique mapping only: fetch_intel.py returned their pages with empty descriptions.

## Deviations and residual risks
- **Presence-only / modelling-dependent:** 1092597 (T1200) only works if the added hardware runs Dropbear; it also fires on every legitimate Dropbear device.
- **FTP rules overlap:** 1092594 and 1092595 both fire on `RETR <tool>.exe`; per capture both will likely score on both FTP captures.
- **Fast flux vs CDN:** 1092596 cannot tell CDN round-robin answers (5+ A records, short TTL) from flux; the main FP exposure on enterprise benign traffic.
- **SNMP walk by admins** with `public` and **legitimate OS-image netboots** (TFTP) alert by design.
- **T1011 POST exclusion UNTESTED** (no large HTTP POST to 8080 in any trace); a plaintext non-HTTP protocol on 8080 would alert.
- **Checksum mode:** four rules need `-k none` on these lab traces (profile NOTE above).
- **Engine nondeterminism:** counts were stable across three runs (80/112/1/1+1/1/1+1/13/1).
- Not run against the dataset; any dataset score is post-hoc.
