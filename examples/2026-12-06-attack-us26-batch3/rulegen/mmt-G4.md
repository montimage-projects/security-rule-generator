# MMT-Security rules: issue #91 batch 3, group G4 (network discovery, transfer and SSH)

Engine: **MMT-Security 1.2.20 (a78a4fd)** with **MMT-DPI 1.10.3 (6a0afb46)**, Docker image `attack-us26-b2/mmt:1.2.20` (arm64). It ran through a copy of the batch-2 shim in `~/experiments/attack-us26-b3/rulegen/mmt-G4/mmt-sec/`, which is identical except that its containers carry the label `attack-us26-b3-mmt-g4=1`.
MMT-DPI attribute checks:
- Every attribute each rule reads was checked with `dpi-lookup proto <p>` / `dpi-lookup check`.
- `probe_attrs.sh` gave a non-zero count on the rule's attack trace for every attribute read. Examples: `tcp.window`/`tcp.data_offset` 254 packets and `tcp.mss` 115 on nmap-scan; `arp.ar_op`/`ar_sip`/`ar_tip` 69 on nmap-sweep; `udp.p_payload` 286 on snmp-enum, 195 on tftp-os-image and 30 on dns-fastflux; `tcp.p_payload` on nc-exfil, ftp-c2-download and ssh-hw-addition.
- Two attributes printed count 0: `dns.answers` (dns-fastflux) and `ssh.p_payload` (ssh-hw-addition). No rule uses either.

Skill: `mmt-rule-generator` v1.17.0, run **unattended** (I made every design-step choice myself; they are recorded below), once per technique.
Where: **every compile, engine run, tshark read and test ran on the DGX** (`dgx-spark-remote`). The rule XML and this report were written on the Mac and copied to the DGX for testing. No container ran beyond the per-test `--rm` engine and tshark containers, and at most 3 ran at a time.
Git: no git command of any kind. The orchestrator commits.

**Overall status: PARTIAL.** I wrote 9 rules (ids 433–441). Each passes its full gate:
- compile with -Werror, lint and info;
- the attack trace fires;
- 0 alerts on the same-protocol benign traces, on all 8 cyberlab benign-noise traces, and on every other batch-3 trace;
- cyberlab capture profiles (checksum-bad, pcapng) give the same verdict.

The PARTIAL comes from three things:
- Four rules (435, 437, 440, 441) parse the payload because MMT-DPI exposes no field for what they read. That is a DPI WORKAROUND (`lab/mmt/G4/dpi-requests.md`).
- `--valgrind` is UNTESTED: the shim cannot wrap docker.
- Four SSH captures have no rule (see *No-rule captures*).

## Fairness statement

**Given:** the 12 G4 capture metadata lines (group, capture, tactic, technique, sub, origin, attack, protocol, tool) and the technique ids.

**Looked at (every source fetched in this run):**
- `fetch_intel.py` pages: ATT&CK T1018, T1046, T1602.001, T1011, T1048.003, T1542.005, T1105, T1570, T1568.001, T1001.002, T1021.004, T1200, T1599.001; CAPEC-287, CAPEC-292, CAPEC-440 and CAPEC-300.
- Fetched with `curl`: the CAPEC STIX mapping bundle, the ATT&CK T1571 page (DET0227 "Detection Strategy for Non-Standard Ports": "protocols inconsistent with the assigned port"), and the CAPEC 287, 292 and 440 HTML pages (to read their descriptions).
- Tool and protocol sources: nmap.org `synscan.html` and `man-host-discovery.html`; nmap `tcpip.cc` and `scan_engine_raw.cc` (default window 1024, `TCP_SYN_PROBE_OPTIONS`); the ET Open `emerging-scan.rules` (sid 2009582); Metasploit 6.4.0 `snmp_enum.rb` and `ftp_server.rb`; RFC 1157, 3416, 1350, 959 and 4253; the OpenBSD `nc(1)` man page; the Microsoft PE-format page; ICANN SSAC SAC025 (fast flux); the Dropbear home page.
- Copies of the fetched pages: `/private/tmp/claude-501/s/167934057363/scratchpad/mmt-G4/intel/`, a scratch directory that is not committed.

**Lab traffic used:**
- the batch-3 G4 lab traces (`~/experiments/attack-us26-b3/labs/G4/*/out/`, with their `profiles/`) and the G4 README;
- as extra negatives, every other pcap under `~/experiments/attack-us26-b3/traces/` (G1–G3 labs too);
- the batch-2 refresh benign-noise set (8 scenarios).

**Not touched:**
- nothing under `~/datasets/`;
- no US26 or CSE-CIC-IDS2018 pcap, CSV or label;
- no per-technique results from the paper;
- no other writer's work dir, report or rule file. Two listings were made and nothing in them was opened:
  - the names of the DGX `rulegen/` dirs, once, while looking for the batch layout;
  - the batch-3 `mmt-rules/` folder, once, in my first orientation command, before any rule existed (other writers share that folder). I did not read the other writers' files there.

I tuned nothing on anything but the lab traces above.

## Lab method and provenance

I generated no extra trace: the G4 lab traces covered every rule I wrote. Provenance labels come from the G4 README and `G4-MANIFEST.tsv`:
- **real**: the open-source tool itself. That covers nmap 7.94SVN, net-snmp 5.9.4 (agent and benign pollers), netcat-openbsd 1.226, tftp-hpa 5.2, vsftpd 3.0.5 with the tnftp client, BIND 9.18.39 with dig, OpenSSH 9.6p1 and Dropbear 2022.83.
- **reimplementation**: the attack side of `snmp-enum` (Metasploit `snmp_enum`, against the real agent) and the FTP server of `ftp-c2-download` (Metasploit `auxiliary/server/ftp`, with the real tnftp client).
- No trace is **crafted**.

How the test runs were set up:
- **Gate run**, per rule: `test_rule.sh --attack <lab out/attack modes> --benign <same-lab benign modes> --profiles rule-test`. The lab profiles were already built.
- **434 profiles**: `nmap-sweep` has no checksum-bad record (ARP only, as the README says), so 434 ran without `--profiles`, and its pcapng copies were run by hand (same verdict: 1 attack alert, 0 benign).
- **Negative run**, per rule: 8 benign-noise traces plus every `*.pcap` under `traces/` except the rule's own attack traces. That is 117–120 benign files per rule, counting the checksum-bad profile copies that sit beside them.
- **HOME_NET**: no rule uses HOME_NET or EXTERNAL_NET, so benign-noise needed no HOME_NET override.
- Logs: `lab/mmt/G4/test-results/results/` (`<id>.gate.txt`, `<id>.neg.txt`, `cand_*`, `existing-35{3,4}.txt`, `434.pcapng.txt`). Driver: `lab/mmt/G4/run.sh`.

## Per-technique results

| Capture (metadata) | Rule(s) | Provenance | Attack alerts | Benign alerts (same-proto + 8 benign-noise + all other batch-3 traces) | Gate |
|---|---|---|---|---|---|
| T1018 Remote_System_Discovery TCP (nmap) | **433** nmap_syn_scan_probe | real nmap -sS -sV | nmap-scan: 100 (one per probe) | 0 (scan-benign, 119 files) | PASS |
| T1018 (extra, ARP mode) | **434** arp_host_sweep | real nmap -sn | nmap-sweep: 1 | 0 (scan-benign, 120 files) | PASS (profiles by hand) |
| T1602.001 SNMP (Metasploit) | **435** snmp_mib_walk | reimplementation of snmp_enum vs real snmpd | snmp-enum: 1 | 0 (snmp-nms, snmp-nms-public [hard negative], 119 files) | PASS, PARTIAL (WORKAROUND) |
| T1011 Exfiltration TCP 8080 (netcat) | **436** raw_tcp_upload_http_alt_port | real netcat | nc-exfil: 1 | 0 (http-8080, 119 files) | PASS |
| T1542.005 Pre-OS Boot TFTP | **437** tftp_os_image_transfer | real tftp-hpa | tftp-os-image: 1; tftp-os-upload: 1 | 0 (tftp-config, 117 files) | PASS, PARTIAL (WORKAROUND) |
| T1105 Ingress Tool Transfer FTP | **438** ftp_retr_executable | reimplementation (server) + real tnftp | ftp-c2-download: 1 | 0 (ftp-benign, 117 files) | PASS |
| T1570 Lateral Tool Transfer FTP | **439** ftp_stor_executable; **438** | real vsftpd + tnftp | ftp-lateral-upload: 1 (439); ftp-lateral-download: 1 (438) | 0 (ftp-benign, 119 / 117 files) | PASS |
| T1568.001 Dynamic Resolution DNS (fast flux) | **440** dns_fast_flux_answers | real BIND + dig | dns-fastflux: 1 | 0 (dns-benign, 119 files) | PASS, PARTIAL (WORKAROUND) |
| T1200 Hardware Additions SSH | **441** ssh_dropbear_embedded_server (presence/inventory rule) | real Dropbear + OpenSSH client | ssh-hw-addition: 1 | 0 (ssh-benign, scp-benign, 4 other SSH attack traces, 119 files) | PASS, PARTIAL (WORKAROUND, weak evidence) |
| T1001.002 Data Obfuscation SSH | **no rule** | — | — | — | see below |
| T1021.004 Remote Services SSH | **no rule** | — | — | — | see below |
| T1599.001 Network Boundary Bridging SSH1 | **no rule** | — | — | — | see below |
| T1599.001 Network Boundary Bridging SSH2 | **no rule** | — | — | — | see below |

**Totals:** 9 rules, ids 433–441; 442–449 unused. 8 of 12 captures have a rule; 4 have none.

**FPR:** 0 benign alerts for every rule on every negative file. A caveat on how much the benign set exercised each rule:
- Client payload to 8080/8000/8888 appears only in http-8080, scan-benign, nmap-scan (the -sV GET), caldera-beacon and http-browse, all real HTTP. These are 436's only non-trivial negatives.
- None of the 8 benign-noise traces carries a DNS response with 2 or more answers, so 440's CDN look-alike is UNTESTED.
- SNMP walks appear only in the attack trace.

**Capture profiles** (checksum-bad and pcapng, `--profiles rule-test`): every rule except 434 gave the same verdict on every profiled copy (PASS profile-provenance and PASS profile lines in each `<id>.gate.txt`). MMT has no checksum switch, which test_rule.sh prints as a NOTE.

**Threshold candidates** (`lab/mmt/G4/candidates/`, logs `cand_*`): every candidate gave 1 attack alert and 0 benign alerts, so the benign set does not separate them. I kept the middle values for the reasons given:

| Rule | Candidates tested | Kept | Why |
|---|---|---|---|
| 434 | 10 / **20** / 30 distinct targets in 5 s | 20 | 10 is close to what a busy router resolves; 30 would miss a sweep of a /27 (the lab sweep reached at least 25). |
| 435 | 10 / **20** / 50 GetNext/GetBulk in 10 s | 20 | 10 risks short NMS table reads; 50 misses small walks. |
| 440 | **3+ A per answer, 10 addresses** / 1+ A, 10 addresses / 2+ A, 6 addresses | 3+ / 10 | The stricter per-answer minimum is kept for CDN resistance, a reason I did not test. |

**Existing-rule comparison** (batch-2 rules on the G4 scan traces):
- Rule 353 (nmap probe strings): 0 alerts on nmap-scan and nmap-sweep. Its probe strings come from the NSE/vuln phase, which this scan did not run.
- Rule 354 (20 distinct ports in 5 s): 1 alert on nmap-scan, 0 on nmap-sweep, 0 on scan-benign.
- So 433 adds a per-probe fingerprint, and 434 covers the ARP sweep that neither existing rule sees.

## How the attack works and how the rule detects it

### Rule 433 — nmap raw SYN port scan (T1018 TCP capture)

**Attack.** As root, nmap's default port scan (-sS, which -sV also uses to find open ports) sends one crafted SYN to each target port and reads the SYN/ACK or RST that comes back. This builds a list of live systems and the services they offer. The capture's description is "service and port discovery", so the SYN+version scan mode is the closest match.

**Signal.** TCP, scanner to target: a SYN-only segment (flags 0x02) with window 1024 and a 24-byte TCP header (data offset 6) whose only option is MSS 1460. It is distinctive because nmap's raw packet builder sets the window to 1024 when the caller gives none, and its SYN probe carries only `TCP_SYN_PROBE_OPTIONS`. An operating system's own connect() opens with a larger window and several options; the lab's benign Linux clients used window 64240 and a 40-byte header.

**Rule logic.** One packet, delay 0. Event 1 requires `tcp.flags == 2`, `tcp.window == 1024`, `tcp.data_offset == 6` and `tcp.mss == 1460`. Event 2 adds the address pair. Every probe is its own flow, so the rule raises one alert per probe (100 on the lab scan).

**Look-alikes.** Other tools built on nmap's raw engine, or tools that copy its SYN (some scanners, nping with defaults), are matched by design. masscan and zmap send option-less SYNs (data offset 5) and are not matched; batch-2 rule 354 catches them by port count. No benign trace matched.

**Evasions.** The rule misses:
- an unprivileged connect scan (-sT), which uses the OS stack;
- a changed window (`--win`) or extra options;
- custom crafted SYNs;
- IPv6, untested.

Version detection after the port scan is not matched by this rule.

**Sources.**
- Attack: https://nmap.org/book/synscan.html — what nmap -sS sends and how it reads replies
- Attack: https://raw.githubusercontent.com/nmap/nmap/master/tcpip.cc — `th_win = htons(1024)` when no window is given
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-scan.rules — ET SCAN NMAP -sS window 1024 (sid 2009582)

**References.**
- ATT&CK: T1018 https://attack.mitre.org/techniques/T1018/ — Remote System Discovery; T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CAPEC: CAPEC-287 https://capec.mitre.org/data/definitions/287.html — TCP SYN Scan
- CVE: none found — searched: attack.mitre.org T1018 and T1046 pages, nmap documentation (a port scan exploits no vulnerability)

### Rule 434 — ARP host sweep (T1018, extra rule on the ARP mode)

**Attack.** On the local segment, nmap's host discovery (-sn, or the discovery phase of any scan run as root) sends an ARP who-has for every address in the range and records the hosts that answer, building a map of remote systems. The capture metadata says TCP, so this rule is an extra that covers the ARP form of the same technique.

**Signal.** ARP requests (op 1) from one sender protocol address for 20 distinct target addresses within 5 s. It is distinctive because a normal host or router resolves only the few neighbours it talks to, while a sweep walks a whole range in seconds. Gratuitous ARP (sender equals target) is ignored.

**Rule logic.** Delay 0. Event 1 is an ARP request plus `em_arpsweep`: a hashed table of 1024 slots, one per sender, holding a 5 s tumbling window and up to 64 distinct targets. It returns 1 once, when the 20th distinct target is reached. Event 2 reports the sender and target. The thresholds can be overridden with MMT_SEC_ARPSWEEP_NEED and MMT_SEC_ARPSWEEP_WIN.

**Look-alikes.** Routers or monitoring tools that ARP-scan their segment (arp-scan, inventory agents) are matched. A gateway refreshing many entries after a reboot could reach 20 in 5 s. No benign trace did.

**Evasions.** The rule misses:
- a slow sweep (more than 5 s per 20 targets);
- discovery that uses ICMP or TCP instead of ARP;
- a sweep spread across several sender addresses;
- passive discovery from the ARP cache.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1018/ — remote system discovery, including the ARP cache and network enumeration
- Attack: https://nmap.org/book/man-host-discovery.html — on a local ethernet network nmap discovers hosts with ARP requests
- Detection: https://attack.mitre.org/techniques/T1018/ — DET0574: sequential ping, arp or traceroute commands to map remote hosts

**References.**
- ATT&CK: T1018 https://attack.mitre.org/techniques/T1018/ — Remote System Discovery
- CAPEC: CAPEC-292 https://capec.mitre.org/data/definitions/292.html — Host Discovery
- CVE: none found — searched: attack.mitre.org T1018, nmap documentation

### Rule 435 — SNMP MIB walk (T1602.001 SNMP capture)

**Attack.** With a read community (here the default `public`), the adversary queries the agent's MIB. Metasploit's `snmp_enum` first gets the system OIDs (sysName.0, sysDescr.0, ...), then walks the interface, IP address, routing, TCP/UDP, process and installed-software tables with GetNext, dumping device configuration and inventory.

**Signal.** SNMP over UDP to port 161, manager to agent: GetNextRequest (PDU tag 0xA1) or GetBulkRequest (0xA5) PDUs, any version, 20 of them from one source to one agent within 10 s. It is distinctive because monitoring systems poll fixed OIDs with GetRequest (0xA0) at intervals, while a burst of GetNext/GetBulk is a table walk, which is how a MIB is dumped. ATT&CK's analytic names "repeated SNMP GETBULK/GETNEXT requests".

**Rule logic.** Delay 0. Event 1 requires `udp.dest_port == 161` and `em_snmpwalk`, which reads the BER structure from `udp.p_payload` (SEQUENCE, version, community, then the PDU tag) and counts walk PDUs per (source, agent) in a 10 s tumbling window. It alerts once, at the 20th. Event 2 adds the addresses. MMT_SEC_SNMPWALK_NEED and MMT_SEC_SNMPWALK_WIN override the thresholds. This is a WORKAROUND: the MMT-DPI snmp dissector has no PDU field.

**Look-alikes.** An administrator's or NMS's snmpwalk or table discovery is matched; that look-alike is accepted, and known NMS hosts should be allow-listed. Plain GetRequest polling, even with `public` and v1, is not matched (the snmp-nms-public hard negative gave 0 alerts).

**Evasions.** The rule misses:
- a slow walk (fewer than 20 requests per 10 s);
- a dump done with GetRequest only, for known OIDs;
- SNMPv3 with privacy (the PDU is encrypted);
- SNMP to a port other than 161;
- a walk spread across several source addresses.

**Sources.**
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/6.4.0/modules/auxiliary/scanner/snmp/snmp_enum.rb — gets the system OIDs, then snmp.walk over the MIB tables
- Attack: https://www.rfc-editor.org/rfc/rfc3416.txt — GetNextRequest-PDU [1] and GetBulkRequest-PDU [5]
- Detection: https://attack.mitre.org/techniques/T1602/001/ — DET0453: abnormal queries for large sets of OIDs, repeated GETBULK/GETNEXT requests

**References.**
- ATT&CK: T1602.001 https://attack.mitre.org/techniques/T1602/001/ — Data from Configuration Repository: SNMP (MIB Dump)
- CAPEC: none found — searched: fetch_intel --capec T1602.001, which gives only one pattern through parent T1602 (collecting data from common resource locations, not an SNMP walk)
- CVE: none found — searched: attack.mitre.org T1602.001, the Metasploit module (abuse of a weak community, not a vulnerability)

### Rule 436 — raw upload to an HTTP-alternate port (T1011 TCP capture)

**Attack.** The adversary pipes a plaintext file into netcat (`nc host 8080 < file`) toward a listener (`nc -l -p 8080`) on a port normally used by HTTP proxies and alternate web servers, so the data leaves on a path other than the C2 channel and looks like web traffic. The capture says TCP 8080 and netcat, so the rule targets the wire, not the medium change that ATT&CK describes for T1011, which no network rule can see.

**Signal.** TCP to destination port 8080, 8000 or 8888, on a connection whose client SYN was seen: the first payload comes from the client, is at least 16 bytes, and is neither an HTTP request nor a TLS record (0x16 0x03). An HTTP request is a payload that starts with a 3–10 letter upper-case method token and a space, or whose first line holds " HTTP/"; the method test also covers a request line longer than one segment. It is distinctive because clients of these ports speak HTTP or TLS first, so a raw byte stream there is a non-HTTP channel on an HTTP port.

**Rule logic.** Delay 0. Event 1 calls `em_rawalt` on every TCP packet (`#is_exist(tcp.p_payload)` keeps packets without payload in the filter):
- a client SYN to the alternate port opens a flow slot (4096 slots, 300 s memory);
- the first payload in either direction decides the connection;
- a server payload first means a server-speaks-first protocol, so no alert;
- a client payload first is checked for HTTP and TLS, and alerts when it is neither.

Mid-stream segments, flows whose SYN was not seen or whose slot was evicted, and clients whose own port is 8080 are never judged. Event 2 adds the addresses. One alert per connection.

**Look-alikes.** These are matched:
- custom binary protocols on 8080/8000/8888 (some Java app servers' admin protocols, game or IoT services);
- WebSocket-free raw TCP tests;
- HTTP/0.9-style requests without a version.

HTTP (curl GETs to http.server, the nmap -sV GET, the Caldera beacon to 8888) and TLS are not matched. Those five traces are the only negatives with client payload to these ports, and all gave 0 alerts.

**Evasions.** The rule misses:
- netcat to any other port;
- a fake "GET / HTTP/1.1" prefix before the data;
- TLS-wrapping (ncat --ssl);
- data sent after the server spoke first;
- a flow that started before the capture.

**Sources.**
- Attack: https://man.openbsd.org/nc.1 — nc connects to or listens on arbitrary TCP ports and sends stdin raw
- Attack: https://attack.mitre.org/techniques/T1011/ — exfiltration over a medium other than the C2 channel
- Detection: https://attack.mitre.org/techniques/T1571/ — DET0227: protocols inconsistent with the assigned port

**References.**
- ATT&CK: T1011 https://attack.mitre.org/techniques/T1011/ — Exfiltration Over Other Network Medium; T1048.003 https://attack.mitre.org/techniques/T1048/003/ — Exfiltration Over Unencrypted Non-C2 Protocol; T1571 https://attack.mitre.org/techniques/T1571/ — Non-Standard Port
- CAPEC: none found — searched: fetch_intel --capec T1011 (no mapping)
- CVE: none found — searched: attack.mitre.org T1011 and T1048.003 (no vulnerability involved)

### Rule 437 — TFTP transfer of a network-device OS image (T1542.005 TFTP capture)

**Attack.** The adversary points a network device's boot configuration at a TFTP server it controls, or plants a modified image on the server the device already uses. At reload, the device netboots the unauthorized image and the adversary gains persistence below the configuration. The lab models this as the image fetch (RRQ of `c2960x-universalk9-mz.152-7.E6.bin` from the rogue server) and the image plant (WRQ of the same name). The SSH step that changes the boot configuration is not part of this capture.

**Signal.** TFTP over UDP to port 69: a read request (opcode 1) or write request (opcode 2) in octet mode whose file name ends in .bin, .pkg, .img or .swi (case-insensitive). It is distinctive because day-to-day TFTP on a managed network mostly moves configuration files (netascii), while a device OS image crossing TFTP is a change event that should match a maintenance window.

**Rule logic.** One packet, delay 0. Event 1 requires `udp.dest_port == 69` and `em_tftp_image`, which reads the opcode, the NUL-terminated file name and the mode from `udp.p_payload` and checks the extension. Event 2 adds the addresses. This is a WORKAROUND: the tftp dissector has no fields.

**Look-alikes.** These are matched and must be allow-listed by server where normal:
- authorized image upgrades over TFTP;
- PXE boot files named *.img (initrd.img);
- IP-phone and AP firmware *.bin.

Configuration transfers (startup-config.txt, netascii) are not matched.

**Evasions.** The rule misses:
- an image renamed to another extension;
- images moved by FTP, SCP or HTTP;
- TFTP on a port other than 69;
- the boot-configuration change itself (SSH, encrypted).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1542/005/ — netbooting an unauthorized network-device image from a malicious TFTP server
- Attack: https://www.rfc-editor.org/rfc/rfc1350.txt — RRQ/WRQ opcode, file name and mode strings
- Detection: https://attack.mitre.org/techniques/T1542/005/ — DET0582: unusual firmware loads during netbooting, suspicious TFTP traffic

**References.**
- ATT&CK: T1542.005 https://attack.mitre.org/techniques/T1542/005/ — Pre-OS Boot: TFTP Boot
- CAPEC: none found — searched: fetch_intel --capec T1542.005 (no mapping)
- CVE: none found — searched: attack.mitre.org T1542.005 (configuration abuse, no vulnerability)

### Rules 438 and 439 — FTP transfer of executables (T1105 and T1570 FTP captures)

**Attack.** For T1105, a compromised host logs into an adversary FTP server (here a reimplementation of Metasploit's `auxiliary/server/ftp`) and downloads its tooling (`RETR tool.exe`). For T1570, the adversary moves tools between internal hosts through a file server: it uploads with `STOR lateral_tool.exe` and fetches with `RETR tool.exe` (real vsftpd).

**Signal.** FTP control channel, client to server:
- 438: a RETR command whose file name ends in an executable or script extension (.exe .dll .scr .sys .msi .ps1 .bat .cmd .vbs .hta .jar .elf, case-insensitive);
- 439: the same test on STOR, STOU or APPE.

It is distinctive because FTP in business use moves documents, reports, logs and archives, while moving executables over cleartext FTP is the classic ingress and lateral path for tools.

**Rule logic.** Both rules are single-packet with delay 0. Event 1 parses the command line in `tcp.p_payload`: the command word, a complete line, and the extension at the end of the argument. Event 2 adds the addresses. The rules are port independent, because the line is matched in any TCP payload. They read `tcp.p_payload` rather than `ftp.packet_request_parameter` (which is extracted) so that FTP on a non-standard port is covered, the same choice as batch-2 rule 340.

**Look-alikes.** Software distribution or patch mirrors that serve installers over FTP, and admins pushing scripts, are matched. Documents, logs and archives are not (the ftp-benign RETR/STOR of .txt files gave 0 alerts).

**Evasions.** The rules miss:
- a renamed tool (.txt, .zip, no extension);
- FTPS or SFTP;
- tools moved over SMB, HTTP or SCP.

The inert stub's MZ header is not checked: the lab stub has no PE header, so a data-channel MZ rule was not written.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1105/ — tools transferred from an external system through alternate protocols such as ftp
- Attack: https://attack.mitre.org/techniques/T1570/ — tools copied between internal systems with ftp and other native tools
- Attack: https://www.rfc-editor.org/rfc/rfc959.txt — RETR, STOR, STOU and APPE commands
- Detection: https://attack.mitre.org/techniques/T1570/ — DET0183: ftp transfers of executables to internal systems, followed by execution

**References.**
- ATT&CK: T1105 https://attack.mitre.org/techniques/T1105/ — Ingress Tool Transfer; T1570 https://attack.mitre.org/techniques/T1570/ — Lateral Tool Transfer
- CAPEC: none found — searched: fetch_intel --capec T1105 and T1570 (no mapping)
- CVE: none found — searched: attack.mitre.org T1105 and T1570 (no vulnerability involved)

### Rule 440 — DNS fast flux (T1568.001 DNS capture)

**Attack.** The adversary hides its C2 server behind a fast-flux name. The authoritative server answers each lookup with several A records with a short TTL and keeps swapping them for other compromised hosts or proxies, so blocking any one address does not cut the channel. The lab uses BIND answering `www.flux.invalid` with 5 A records at TTL 30, rotated every 2 s.

**Signal.** DNS over UDP, server to client (source port 53): responses (QR=1, rcode 0, one question) carrying at least 3 A records, each with a TTL of 300 s or less. Per question name, the rule counts the distinct addresses seen in such responses within 300 s and alerts at 10. It is distinctive because ordinary names keep a stable address set across lookups, while a fluxing name accumulates many addresses within a few TTLs (SAC025 uses a TTL of 180 s).

**Rule logic.** Delay 0. Event 1 requires `udp.src_port == 53` and `em_fastflux`, which parses `udp.p_payload`:
- it hashes the lower-cased question name;
- it walks the answers, following name compression;
- it rejects the response when any A record's TTL exceeds 300 s;
- it adds the A addresses to a per-name set (2048 slots, 32 addresses each, 300 s tumbling window) and returns 1 once, at the 10th distinct address.

Event 2 adds the addresses. MMT_SEC_FLUX_TTL and MMT_SEC_FLUX_NEED override the thresholds. This is a WORKAROUND: `dns.answers` is never extracted on this build.

**Look-alikes.** CDN and cloud load-balancer names that hand out large rotating pools with short TTLs (ELB-style 60 s with up to 8 A records) can reach 10 distinct addresses; this is UNTESTED, because no benign trace has multi-A responses. Long-TTL names, single-address answers and stable pools are not matched (dns-benign, TTL 3600/86400, gave 0 alerts).

**Evasions.** The rule misses:
- a flux of fewer than 3 A records per answer;
- TTLs above 300 s;
- a rotation slower than 10 new addresses per 300 s;
- double-flux NS rotation;
- DNS over TCP, DoH or DoT;
- responses seen only from a resolver whose cache smooths the rotation.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1568/001/ — many IPs swapped at high frequency behind one name, short TTL
- Attack: https://www.icann.org/en/system/files/files/sac-025-en.pdf — ICANN SSAC SAC025 on fast-flux hosting: A records with TTL 180 s, rotated on expiry
- Detection: https://attack.mitre.org/techniques/T1568/001/ — DET0485: the same domain returns multiple IPs in short succession with low TTL values

**References.**
- ATT&CK: T1568.001 https://attack.mitre.org/techniques/T1568/001/ — Dynamic Resolution: Fast Flux DNS
- CAPEC: none found — searched: fetch_intel --capec T1568.001 (no mapping)
- CVE: none found — searched: attack.mitre.org T1568.001, SAC025

### Rule 441 — embedded SSH endpoint (Dropbear) (T1200 SSH capture)

**Attack.** The adversary plugs an implant into the network (a small single-board computer, a rogue access point or similar) and reaches it, or pivots through it, over SSH. The lab models the added device as a host running the embedded SSH server Dropbear, which the attacker logs into. That is the lab's modelling choice: an implant running OpenSSH is just as plausible.

**Signal.** TCP, either direction: a segment whose payload starts with the SSH identification string `SSH-2.0-dropbear`, the RFC 4253 banner carrying Dropbear's software version. It is distinctive because managed servers and workstations announce OpenSSH or another vendor build, so a Dropbear banner reveals an embedded device speaking SSH. On a network without sanctioned Dropbear devices, that is an unexpected new SSH endpoint.

**Rule logic.** One packet, delay 0. Event 1 compares the first 16 bytes of `tcp.p_payload` with `SSH-2.0-dropbear`. Event 2 adds the addresses. This is a presence/inventory rule: it flags any Dropbear endpoint. It is a WORKAROUND, because the ssh dissector exposes no banner.

**Look-alikes.** Routers, NAS boxes, IoT devices and some appliances that ship Dropbear are matched and must be allow-listed. OpenSSH sessions are not matched (ssh-benign, scp-benign and the four OpenSSH attack traces gave 0 alerts).

**Evasions.** The rule misses:
- an implant running OpenSSH;
- an implant with a modified banner;
- an implant that calls out over TLS, DNS or another protocol, or uses no SSH at all;
- an implant that only taps passively.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1200/ — hardware added to a network as an access vector
- Attack: https://matt.ucc.asn.au/dropbear/dropbear.html — Dropbear: a small SSH server for embedded Linux systems such as wireless routers
- Attack: https://www.rfc-editor.org/rfc/rfc4253.txt — SSH identification string (section 4.2)
- Detection: https://attack.mitre.org/techniques/T1200/ — DET0069: a new network interface or device observed on the network

**References.**
- ATT&CK: T1200 https://attack.mitre.org/techniques/T1200/ — Hardware Additions
- CAPEC: CAPEC-440 https://capec.mitre.org/data/definitions/440.html — Hardware Integrity Attack (a component changed or newly installed at the victim location to carry out an attack)
- CVE: none found — searched: attack.mitre.org T1200, Dropbear home page

## No-rule captures (with reasons)

The G4 README states that the SSH traces carry no content signal, and I checked this against the wire:
- every session uses the same OpenSSH 9.6p1 banners and KEXINIT as the benign sessions;
- everything after key exchange is encrypted;
- sizes are similar (scp-stego-jpg and scp-benign differ by under 0.2 kB).

A presence rule ("an SSH session") would fire on ssh-benign and scp-benign, failing the same-protocol benign gate and the benchmark's FPR, so I did not keep one.

- **T1001.002 Data Obfuscation SSH (steghide JPG over scp).** The hidden data is inside an encrypted scp transfer of an ordinary JPEG. Nothing on the wire separates it from the benign scp of the cover image. No rule.
- **T1021.004 Remote Services SSH.** This is an ordinary interactive OpenSSH login, the same as admin SSH. Telling them apart needs host novelty (first SSH between two hosts) or credential context. A learn-then-detect rule was considered and rejected: the benchmark traces give no benign lead-in, and admin SSH in benign traffic would trip it. No rule.
- **T1599.001 Network Boundary Bridging SSH1 (exec iptables) and SSH2 (PTY iptables).** The iptables and NAT changes run inside encrypted SSH channels. The effect, new forwarded or NATed flows across the boundary, would show only on traffic after the change, which these captures do not contain. Exec versus PTY sessions differ only in encrypted channel requests. No rule for either capture.

## DPI gaps and workarounds

Rules 435 (snmp PDU tag), 437 (tftp opcode, file name, mode), 440 (dns answers; `dns.answers` count 0) and 441 (ssh banner; `ssh.p_payload` count 0) parse the payload themselves. Each is a WORKAROUND, so each of those rules is PARTIAL.

The requested fields are listed in `lab/mmt/G4/dpi-requests.md`. That file is a note only: no issue was filed (unattended, git- and issue-free).

## Deviations

- **Gate, lab and cyberlab:** test_rule.sh was run through a copy of the MMT shim labelled `attack-us26-b3-mmt-g4`, as the brief asks; the batch-2 shim hard-codes the `attack-us26-b2` label. I ran no `cyberlab run`: the G4 lab traces were already built.
- **Not run:** Step 7 (`check/` integration, regression) and Step 9 (PR) were not run, as the brief asks: no git, and the rules go to the batch's `mmt-rules/` folder.
- **UNTESTED:**
  - `--valgrind`: the shim wraps docker.
  - Threshold overrides through `MMT_SEC_*`: the shim passes no `-e`. Candidates were tested with edited defaults instead.
  - 440's CDN look-alike, as noted above.
- **Container labels:** the tshark (`cyberlab/tools:local`) and xmllint runs used short-lived unlabelled `docker run --rm --network none` containers, as did the one-off `grep is_exist` lookup in the MMT image. My first `probe_attrs.sh` calls went through the batch-2 shim, labelled `attack-us26-b2=mmt`, before I made the `attack-us26-b3-mmt-g4` copy. No container outlived its command.
- **Skill run files:** the skill's per-run files (`brief.md`, `research.md`, `attack-signal.md`, `questions.md`) were not written separately. This report holds their content: the brief and the unattended choices in *Per-technique results* and *Threshold candidates*, the research in the source lists, the seven parts per rule, and the decisions under *Deviations*. The rule 436 HTTP-method check was added after a review of its false-positive paths, and 436 was re-run in full (still 1 attack alert and 0 benign on 119 files).
- **434:** an extra rule on the ARP mode of T1018. Its capture-profile check was done by hand on the pcapng copies; ARP has no checksum.
- **Shapes and evidence:**
  - 441 is a presence/inventory rule, and its evidence depends on the lab's choice to give the added hardware a Dropbear server.
  - 438/439 match file names, not file content.

## Exact test commands (on the DGX)

```bash
ssh dgx-spark-remote
. ~/experiments/attack-us26-b3/bin/env.sh
S=$SRG/skills/mmt-rule-generator/scripts
cd $B3/rulegen/mmt-G4                      # rules/ = copies of mmt-rules/433..441, mmt-sec/ = labelled shim copy
dpi-lookup proto snmp; dpi-lookup proto tftp; dpi-lookup proto ssh; dpi-lookup proto dns   # generic attributes only
$S/probe_attrs.sh $B3/traces/attack-us26-b3-g4-dns/dns-fastflux.pcap udp.p_payload udp.len udp.src_port dns.ancount dns.answers
./run.sh 436        # = MMT_SEC_REPO=$PWD/mmt-sec test_rule.sh --rule rules/436.*.xml --id 436 \
                    #     --attack $B3/labs/G4/attack-us26-b3-g4-ncexfil/out/nc-exfil.pcap \
                    #     --benign $B3/labs/G4/attack-us26-b3-g4-ncexfil/out/http-8080.pcap --profiles rule-test
                    #   then the same rule with --benign on the 8 benign-noise traces + every other $B3/traces/**/*.pcap
printf '%s\n' 433 434 435 436 437 438 439 440 441 | xargs -P3 -I{} ./run.sh {}       # all rules, 3 at a time
RULE=cand/440.cand_440b.xml TAG=cand_440b ./run.sh 440                                # a threshold candidate
$S/test_rule.sh --rule rules/434.arp_host_sweep.xml --id 434 \
  --attack $B3/labs/G4/attack-us26-b3-g4-scan/out/profiles/pcapng/nmap-sweep.pcapng \
  --benign $B3/labs/G4/attack-us26-b3-g4-scan/out/profiles/pcapng/scan-benign.pcapng  # 434 pcapng by hand
$S/test_rule.sh --rule $SRG/examples/2026-12-05-attack-us26-batch2/mmt-rules/354.*.xml --id 354 \
  --attack .../nmap-scan.pcap --attack .../nmap-sweep.pcap --benign .../scan-benign.pcap   # existing-rule comparison (also 353)
```

On the Mac (no MMT): `python3 skills/mmt-rule-generator/scripts/check_attack_signal.py --report examples/2026-12-06-attack-us26-batch3/rulegen/mmt-G4.md --rule <each of the 9 rule files>` prints RESULT PASS.

## Files

- Rules: `examples/2026-12-06-attack-us26-batch3/mmt-rules/{433..441}.*.xml`, one rule per file. Each header comment carries Attack / Signal / Sources / References / Thresholds / Evidence.
- `examples/2026-12-06-attack-us26-batch3/lab/mmt/G4/` holds:
  - `run.sh`: the test driver;
  - `candidates/`: threshold candidates for 434, 435 and 440;
  - `test-results/results/`: every gate, negative, candidate, existing-rule and pcapng log;
  - `dpi-requests.md`.
  - No pcap: no extra trace was generated, so there is no SHA256SUMS.
- This report: `examples/2026-12-06-attack-us26-batch3/rulegen/mmt-G4.md`.
