# ATT&CK Enterprise network attack PCAPNG dataset (NetworkEnterprise-US26): SecRuleGen rules vs the paper's Snort/ET baseline, 6-pcap pilot

Issue [#91](https://github.com/montimage-projects/security-rule-generator/issues/91). Rules for **mmt-security**,
**Snort 3** and **Suricata 7**, written by the three generator skills from each capture's ATT&CK id and its one-line
description, replayed on the dataset captures and scored the way Muñoz-Calle et al. (*Computers & Security* 172,
2027, 105189) score Snort 2: a pcap is detected if any alert fires (Table 4), with flow-level recall on the
Type-P flows as a second measure. False positives were measured on a documented CSE-CIC-IDS2018 benign subset
(one day, 204 hosts, 4,259,831 flows) with the paper's metrics (FPR per flow, FTTAR, GM). ET Open was re-run on
Snort 2.9.20 and Suricata 7.0.17 as stand-ins for the paper's RS2 and RS5.

**Result: PARTIAL.** The published dataset holds only **6 of its 110 pcaps** (section 1.1), so this is a
6-pcap pilot covering 5 techniques, not the 20-technique batch the issue asks for. On those 6 pcaps each of our
engines detects 3 (any alert, the paper's unit), and the three together detect 4; ET Open default detects 5 and ET
Open max all 6. Counted only by the rule written for the technique, each engine detects 2 and the union 3: the
"T1203 Ares botnet" pcap is caught by our cross-site scripting rules (and by ET's), because it contains CIC-IDS2018's
XSS attack, not Ares (section 5). On the benign subset our rules flag far fewer flows than ET: FPR 0.0112 (Snort 3),
0.000415 (Suricata), 0.0000007 (MMT) against 0.135 (ET default, Snort 2) and 0.376 (ET max). Almost all of the
Snort 3 figure comes from one rule, 1091053 (section 4.5). GM is about 0.70 for all three of ours, held down by
TPR; ET's 0.79–0.85 is held down by FPR. Two of the six pcaps (T1046, T1498.001-TCP) were detected by no rule of
ours; section 5 shows that neither holds the attack its metadata names.

## How the attack works and how the rule detects it

_Condensed from the rule headers and the writers' notes in rulegen/*.md, which have the full per-engine text, lab
counts and sources. Written after the replays; no rule changed. What each rule scored on the dataset is in section 4._

### Rules 265, 266, 267, 268, 1091001, 1091002, 1091003, 1092001 and 1092002 — T1046 Network Service Discovery (port scan, sweep, remote shell)

**Attack.** The attacker maps the victim network: nmap's SYN scan sends one raw SYN to each port (closed ports answer
with a reset, open ones with SYN/ACK), a sweep sends SYNs to every host of a subnet, and with the services known the
attacker tries BSD r-services (rsh, rlogin, rexec) hoping a host trust relation lets a command run without a password.

**Signal.** TCP and UDP. A scan shows as one source reaching many ports of one host in seconds (20 distinct ports in
5 s), or as a burst of closed-port resets with sequence number 0 back to the scanner (RFC 9293 3.10.7.1), or as
nmap's raw SYNs with window 1024 and only an MSS option. A sweep is SYNs to 20 hosts of one /24 in 5 s. An r-services
attempt is a session start on TCP 512–514 carrying NUL-terminated stderr port, user names and command.

**Rule logic.** MMT 265/266: distinct TCP/UDP destination ports per (source, destination) in a 5 s window, alert at
the 20th; 267: distinct hosts of one /24 receiving SYNs, alert at the 20th in 5 s; 268: payload format of an rsh,
rlogin or rexec start on 512–514. Snort 1091001: RST+ACK with seq 0, more than 30 in 3 s to one destination; 1091002:
SYN with window 1024, more than 20 in 2 s from one source; 1091003: rsh request from a source port 512–1023 to 514.
Suricata 1092001: SYN, window 1024, 24-byte header with MSS 1460 only, 10 in 5 s by source; 1092002: RST+ACK with
seq 0, 20 in 5 s to one host.

**Look-alikes.** Page loads (many connections, one port), FTP passive transfers and monitoring probes of 20 ports;
on the CSE-CIC-IDS2018 benign subset 1091001 and 1092002 fired on clients retrying HTTPS to a remote :443 that
answers every SYN with RST/ACK (476 and 1,768 FP flows, section 4.5). Legacy administration over rsh fires 268 and
1091003 by design.

**Evasions.** Slow scans (nmap -T0/-T1), scans split over many sources, connect scans (-sT, 1091002/1092001 miss),
filtered ports (no resets), masscan or zmap windows, ICMP-only sweeps, and remote shells over SSH or Telnet. The
dataset's T1046 pcap holds no scan at all (section 5).

**Sources.**
- Attack: https://nmap.org/book/man-port-scanning-techniques.html — SYN scan; closed ports answer with RST
- Attack: https://man.freebsd.org/cgi/man.cgi?query=rshd&sektion=8 — rsh request format and privileged source port
- Detection: https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1 — a closed port answers a SYN with SEQ=0, RST+ACK

**References.**
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery; T1021 https://attack.mitre.org/techniques/T1021/ — Remote Services
- CAPEC: CAPEC-300 https://capec.mitre.org/data/definitions/300.html — Port Scanning; CAPEC-292 https://capec.mitre.org/data/definitions/292.html — Host Discovery
- CVE: none found — searched: cve.org and the rule writers' notes (scanning exploits no vulnerability)

### Rules 269, 1091010, 1091011, 1091012, 1091013, 1092010 and 1092011 — T1190 SQL injection against DVWA

**Attack.** DVWA's SQL Injection page builds "SELECT first_name, last_name FROM users WHERE user_id = '$id'" from the
id parameter and prints MySQL errors. The attacker closes the quote and appends boolean tests, UNION SELECT or
error-forcing functions, by hand or with sqlmap, to read the database.

**Signal.** HTTP, client to server: SQL syntax after a closing quote or number in the request URI or form body (a
quote plus AND/OR and a comparison, UNION SELECT, information_schema, SLEEP/BENCHMARK, a quote plus comment). Also
sqlmap's default User-Agent, and MySQL's "You have an error in your SQL syntax" in a reply.

**Rule logic.** MMT 269: em_sqli on the normalised request line and body (a per-connection flag decodes a POST body
sent in its own segment). Snort 1091010 (http_uri pcre), 1091011 (http_client_body pcre), 1091012 (User-Agent
starting "sqlmap/"), 1091013 (file_data "You have an error in your SQL syntax"). Suricata 1092010 (http.uri pcre),
1092011 (url-decoded form body pcre). No thresholds.

**Look-alikes.** Searches with apostrophes or the words "union" and "select" stay silent in the writers' benign
traces. Free text that really contains SQL, database admin consoles, and applications that leak SQL errors for their
own bugs would alert. On the benign subset: Snort 1091011 and MMT 269 fired twice each, Suricata 1092010/1092011 never.

**Evasions.** Inline comments inside keywords, CHAR()/hex string building, JSON or multipart bodies, sqlmap
--random-agent or tamper scripts, and HTTPS.

**Sources.**
- Attack: https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli/source/low.php — the injectable query and error output
- Attack: https://github.com/sqlmapproject/sqlmap/blob/master/lib/core/settings.py — sqlmap's default User-Agent
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET SQL injection and SQL-error-in-response rules (compared after writing)

**References.**
- ATT&CK: T1190 https://attack.mitre.org/techniques/T1190/ — Exploit Public-Facing Application
- CAPEC: CAPEC-66 https://capec.mitre.org/data/definitions/66.html — SQL Injection
- CVE: none found — searched: cve.org (DVWA is deliberately vulnerable; no product CVE)

### Rules 270, 271, 1091030, 1091031, 1091032, 1091033, 1092020 and 1092021 — T1203 "Botnet attack" (Ares C2)

**Attack.** The dataset metadata names Ares ("Ares, Screenshot and key logging"). Ares is a Python remote-access
tool: the agent on the compromised host polls the Ares web server for commands (2016: GET /api/pop?botid=..&sysinfo=..;
2017: POST /api/USER_MAC/hello with JSON), runs them, and posts the output, screenshots and files back to
/api/report and /api/upload.

**Signal.** HTTP on the C2 port. Every server reply carries "Server: Ares"; the agent's beacon and report paths and
field names (botid, sysinfo, output, a multipart part "uploaded", an agent id USER_MACDECIMAL) are Ares's protocol.

**Rule logic.** MMT 270: agent request POST /api/USER_MACDECIMAL/(hello|report|upload); 271: response header
"Server: Ares". Snort 1091030 (Server: Ares), 1091031 (2016 pop beacon), 1091032 (2017 hello beacon with a
"platform" JSON key), 1091033 (report/upload with Ares form fields). Suricata 1092020 (agent POST path), 1092021
(http.server is exactly "Ares"). Lab traces used the real Ares server and agent (Snort, Suricata) or emulators built
from its source (MMT).

**Look-alikes.** REST job-queue APIs with /api/pop, /api/report and /api/upload paths stay silent in the lab; an
unrelated server that really names itself "Ares" would fire the server-header rules. None of these rules fired on
the benign subset.

**Evasions.** HTTPS C2, a reverse proxy that rewrites the Server header, edited routes or field names. The
keylogging named in the metadata travels through /api/report in the 2016 agent and was not exercised. On the dataset
none of these rules fired: the pcap holds XSS requests, not Ares (section 5).

**Sources.**
- Attack: https://github.com/sweetsoftware/Ares/tree/65503b38406ed2b85b030a5421b2aa2feb64afc1 — 2016 agent (pop/report/upload, keylogger and screenshot modules) and server (Server: Ares)
- Attack: https://github.com/sweetsoftware/Ares/tree/886afe27daac7ef5d1b269eb6dc93b639b6cd2cd — 2017 agent (hello/report/upload) and Flask server
- Detection: none found — searched: ET Open emerging-all.rules for Snort 2.9 (its "Ares" rules are for the Ares Galaxy P2P client); the Suricata writer later noted ET check-in rule 2062174

**References.**
- ATT&CK: T1203 https://attack.mitre.org/techniques/T1203/ — Exploitation for Client Execution; T1071.001 https://attack.mitre.org/techniques/T1071/001/ — Application Layer Protocol: Web Protocols; T1113 https://attack.mitre.org/techniques/T1113/ — Screen Capture; T1041 https://attack.mitre.org/techniques/T1041/ — Exfiltration Over C2 Channel
- CAPEC: none found — searched: fetch_intel.py T1203 --capec (no CAPEC pattern maps to T1203)
- CVE: none found — searched: cve.org (Ares exploits no vulnerability)

### Rules 272, 273, 274, 275, 1091020, 1091021, 1091022, 1091023, 1091024, 1092030, 1092031, 1092032, 1092033 and 1092034 — T1210 web application attack on DVWA (Selenium)

**Attack.** A browser automation framework drives a browser through DVWA's vulnerable modules: it guesses the
password of the login, injects script into the reflected and stored XSS pages, appends shell commands to the ping
form, and points the file-inclusion page at system files.

**Signal.** HTTP, client to server: script markup (script tag, on-event handler, javascript:, iframe,
document.cookie) in the URI or body; a shell separator followed by a command in a form value; two ../ steps, a
system file or a PHP stream wrapper in the URI; and many login attempts from one source (10 in 60 s).

**Rule logic.** MMT 272 (XSS), 273 (command injection), 274 (traversal/inclusion) on the normalised request line and
body; 275: 10 different passwords from one source to one server in 60 s. Snort 1091020/1091021 (XSS in URI/body),
1091022 (command injection in a form field), 1091023 (traversal in the raw URI), 1091024 (more than 10 URIs with
password= in 60 s, GET only). Suricata 1092030/1092031 (XSS in URI/body), 1092032 (GET with password=, 10 in 60 s),
1092033 (POST body with password=, 10 in 60 s), 1092034 (command injection in a form body).

**Look-alikes.** Rich-text editors and CMS pages that post HTML, support forms where users paste shell snippets, and
SSO flows that repeat password= would alert. None of these rules fired on the benign subset.

**Evasions.** HTML-entity or double encodings, payloads split across parameters, IFS-variable tricks instead of
spaces, brute force slower than 10 guesses a minute, and HTTPS. Snort 1091024 reads only GET query strings, so the
dataset's POST brute force passed it (section 4.2).

**Sources.**
- Attack: https://github.com/digininja/DVWA/tree/master/vulnerabilities — brute, exec, xss_r, xss_s and fi sinks
- Attack: https://capec.mitre.org/data/definitions/63.html — cross-site scripting
- Detection: none found — searched: ET Open emerging-all.rules (its XSS, command-injection and traversal rules are per application)

**References.**
- ATT&CK: T1210 https://attack.mitre.org/techniques/T1210/ — Exploitation of Remote Services; T1190 https://attack.mitre.org/techniques/T1190/ — Exploit Public-Facing Application; T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing
- CAPEC: CAPEC-63 https://capec.mitre.org/data/definitions/63.html — Cross-Site Scripting (XSS); CAPEC-88 https://capec.mitre.org/data/definitions/88.html — OS Command Injection; CAPEC-126 https://capec.mitre.org/data/definitions/126.html — Path Traversal; CAPEC-49 https://capec.mitre.org/data/definitions/49.html — Password Brute Forcing
- CVE: none found — searched: cve.org (DVWA is deliberately vulnerable; no product CVE)

### Rules 276, 1091050, 1091051 and 1092040 — T1498.001 HTTP flood (LOIC)

**Attack.** LOIC in HTTP mode floods a web server from many threads; each opens a new TCP connection, sends one short
GET (Host, a random Firefox 36–46 User-Agent and Accept: */* in current builds; Host and an MSIE 6.0 User-Agent in
older ones), reads at most 128 bytes and reconnects.

**Signal.** HTTP to one server: many requests or new connections per second from one source, and a header block that
is exactly LOIC's (browsers send a full header set and reuse connections).

**Rule logic.** MMT 276: 100 HTTP requests from one source to one server port within 1 s. Snort 1091050: LOIC's exact
header block, more than 20 per second by source; 1091051: more than 50 SYNs per second from one source to an HTTP
port. Suricata 1092040: header-name list exactly Host, User-Agent and optional Accept/Accept-Encoding/Keep-Alive,
50 in 5 s by source.

**Look-alikes.** Fast curl loops, health checkers and busy NAT gateways can cross the rate rules. On the benign
subset MMT 276 fired once (one alert from a public web server); the others never fired.

**Evasions.** A slower flood, many sources each under the per-source threshold, and a forged browser header set. The
dataset's HTTP flood averages about 7.7 new connections per second per attacker (section 5): only Snort 1091051
crossed its threshold, 126 times.

**Sources.**
- Attack: https://github.com/NewEraCracker/LOIC/blob/master/src/HTTPFlooder.cs — HTTP flood loop, one request per connection
- Attack: https://github.com/NewEraCracker/LOIC/blob/master/src/Functions.cs — RandomHttpHeader and RandomUserAgent
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET DOS Terse HTTP GET Likely LOIC (sid 2019346)

**References.**
- ATT&CK: T1498.001 https://attack.mitre.org/techniques/T1498/001/ — Network Denial of Service: Direct Network Flood
- CAPEC: CAPEC-488 https://capec.mitre.org/data/definitions/488.html — HTTP Flood; CAPEC-469 https://capec.mitre.org/data/definitions/469.html — HTTP DoS; CAPEC-125 https://capec.mitre.org/data/definitions/125.html — Flooding
- CVE: none found — searched: cve.org (a flood exploits no vulnerability)

### Rules 277, 278, 1091052, 1091053, 1092041 and 1092042 — T1498.001 TCP flood (LOIC)

**Attack.** LOIC in TCP mode connects to the target port and sends its message, by default "U dun goofed", again and
again on each connection, reconnecting when the server drops it: a data flood on established connections.

**Signal.** TCP, client to server: the default message; many small data segments per second from one source; and,
on a web port, connections whose first data segment is not an HTTP request line or TLS record.

**Rule logic.** MMT 277: 200 small one-way data segments from one source to one server port in 1 s; 278: "U dun
goofed" in a payload. Snort 1091052: the default message on more than 3 connections in 5 s from one source; 1091053:
first data segment to an HTTP port that starts with neither an HTTP method nor 16 03, more than 5 connections in
10 s from one source. Suricata 1092041: the default message; 1092042: 300 data segments of 1–99 bytes from one
source in 2 s.

**Look-alikes.** Chatty small-packet protocols cross the segment-rate rules. On the benign subset 1091053 fired
411,438 times (47,254 FP flows) on Windows TCP keep-alive probes, 1-byte segments sent every 10 s on idle HTTP
connections (section 4.5); 277, 278, 1091052, 1092041 and 1092042 never fired.

**Evasions.** A custom message (1091052, 1092041 and 278 miss), floods to non-web ports (1091053 misses), and many
sources under the per-source thresholds. The dataset's "TCP flood, LOIC" pcap is an HTTP flood by HOIC (section 5),
which no rule here looks at.

**Sources.**
- Attack: https://github.com/NewEraCracker/LOIC/blob/master/src/XXPFlooder.cs — TCP/UDP flood loop
- Attack: https://github.com/NewEraCracker/LOIC/blob/master/src/frmMain.Designer.cs — the default message "U dun goofed"
- Detection: https://www.rfc-editor.org/rfc/rfc9112#section-3 — an HTTP/1.1 request starts with a request line

**References.**
- ATT&CK: T1498.001 https://attack.mitre.org/techniques/T1498/001/ — Network Denial of Service: Direct Network Flood
- CAPEC: CAPEC-482 https://capec.mitre.org/data/definitions/482.html — TCP Flood; CAPEC-125 https://capec.mitre.org/data/definitions/125.html — Flooding
- CVE: none found — searched: cve.org (a flood exploits no vulnerability)

## 1. Dataset and setup

### 1.1 What the published dataset contains

| | |
|---|---|
| Dataset | NetworkEnterprise-US26, University of Seville, DOI 10.12795/11441/188391, CC BY-NC-ND 4.0 |
| File | NetworkEnterprise-US26.tar.gz, 2,063,806,788 bytes, sha256 dbcfafe29332185182c2585ab5d1a3b4e13467ecfbeda08592422e491eba87cb, gzip OK |
| Source | the DSpace bitstream given in the issue, downloaded 2026-12-02; the item has no other data bitstream |
| Contents | attacks/Attack_pcaps.csv (110 rows), all 110 flow CSVs, and **6 pcaps**, all in attacks/pcaps/cic2018/ |
| Missing | 104 pcaps: 7 of the 13 CIC2018-origin captures and all 97 "New" ones; the whole snort/ directory (Snort 2 configs, the frozen Apr-2026 rule sets, the pruning CSVs), although the dataset README lists them |

So neither the paper's 110-capture set nor its exact rule sets can be replayed from the published archive. The
user chose to run the 6 available pcaps as a pilot. The full benchmark needs the remaining captures and the
snort/ directory from the authors; we recommend contacting them.

### 1.2 The pilot captures

From evidence/captures.tsv. "P pairs" counts the Type-P flows after pairing both directions (flows.py). The
metadata columns are the Attack_pcaps.csv text given to the rule writers (the T1046 tool field was not given).

| Capture | Technique | Attack (metadata) | Tool (metadata) | Packets | P pairs | Label rule |
|---|---|---|---|---:|---:|---|
| T1046-Network_Service_Discovery1 | T1046 | Multiple scanning activities, including Remote Shell attempts based on reconnaissance of the victim network | LOIC (sic) | 1,633 | 1 | csv-type |
| T1190-Exploit_Public-Facing_Application-HTTP1 | T1190 | SQL Injection | DVWA | 527 | 50 | csv-type |
| T1203-Exploitation_for_Client_Execution | T1203 | Botnet attack | Ares, Screenshot and key logging | 34,041 | 116 | csv-type |
| T1210-Exploitation_of_Remote_Services-HTTP | T1210 | Web application attack | DVWA, In-house selenium framework | 34,788 | 260 | csv-type |
| T1498.001-Network_Denial_of_Service-HTTP | T1498.001 | HTTP flood | LOIC | 2,601,271 | 289,328 | typeless->P |
| T1498.001-Network_Denial_of_Service-TCP | T1498.001 | TCP flood | LOIC | 10,749,179 | 659,764 | typeless->P |

The two flood CSVs have no Type value on any row; every flow there is between one of 10 attacker hosts and the
victim's port 80, so all are counted as P (typeless->P).

### 1.3 Engines and pipeline

| Ruleset | Engine | Rules |
|---|---|---|
| snort (ours) | Snort 3.7.3.0 | 20 rules, sids 1091001–1091053 (evidence/replay/snort.rules) |
| suricata (ours) | Suricata 7.0.17 | 14 rules, sids 1092001–1092042 (evidence/replay/suricata.rules) |
| mmt (ours) | MMT-Security 1.2.20 (a78a4fd) + MMT-DPI 1.10.3 | 14 rules, ids 265–278 (mmt-rules/) |
| et2-default | Snort 2.9.20 | ET Open 11346 for Snort 2.9 as shipped: 52,996 enabled rules. Stand-in for RS2 (36,658 rules, Apr 2026) |
| et2-max | Snort 2.9.20 | et2-default plus every commented rule: 71,918 loaded. Stand-in for RS5 (64,762 rules) |
| et2-max-nodeleted | (derived) | et2-max alerts without emerging-deleted.rules (69,012 rules) |
| et-suricata | Suricata 7.0.17 | ET Open 11346 for Suricata 7.0.17: 53,116 enabled rules. Secondary baseline |

Ruleset provenance and hashes: evidence/et-open/ruleset.txt. All runs were on lg-montimage (ssh alias lg-remote,
Ubuntu x86_64, 16 cores, 31 GB); nothing was built or run on macOS. The harness is a parameterised copy of the
TII-SSRC-23 scripts (evidence/scripts/README.md):

1. prep.sh: captures.tsv and flows_profile.tsv (all 110 CSVs parsed).
2. et_prep.sh: downloads ET Open and builds the three ET baselines and the Snort 2 config.
3. run_all.sh / run_one.sh: each ruleset on each pcap; alerts.py streams the raw log into a per-alert table and
   deletes the log.
4. score.py / score_all.sh: detection and P-flow recall (detection.csv, scores.csv, per-sid counts.tsv);
   table4.py compares with the paper (table4_compare.csv).
5. fp_run.sh / fp_score.py: the same rulesets on the benign subset (evidence/fp/).

All 36 attack-side replays (6 rulesets × 6 pcaps) exited 0, and Snort 2, Snort 3 and Suricata analysed every packet
of every pcap (runs/*/*/status). The slowest job was et2-max on the TCP flood, 1,361 s.

## 2. Fairness

- **Writers' inputs.** One subagent per engine ran its generator skill (mmt-rule-generator, snort-rule-generator,
  suricata-rule-generator) in unattended mode. Each was given the technique id and the Attack_pcaps.csv "Attack"
  and "Attack tool" text for the 6 pcaps (T1046 was given its description without the tool field), the fact that
  the captures come from CSE-CIC-IDS2018, and issue #91. That is metadata only: no traffic, no flow labels.
- **What they researched.** fetch_intel.py pages for ATT&CK and CAPEC, the tools' source code (nmap, sqlmap, Ares,
  LOIC, DVWA), RFCs and existing ET rules. Each writer lists its sources in rulegen/*.md.
- **What they tested on.** Only their own cyberlab captures or crafted traces (lab/). Real tools where available
  (nmap, rsh, sqlmap, Selenium and both Ares versions for Snort; nmap and Ares for Suricata; nmap for MMT); LOIC was
  re-implemented from its source by all three, and DVWA was stood in for by nginx in the Suricata and MMT labs.
- **What they did not see.** Each writer states it never opened, listed or replayed anything under
  ~/datasets/attack-us26 or ~/experiments/attack-us26 on the replay host, nor any CSE-CIC-IDS2018 pcap, CSV or
  label (rulegen/*.md, "Fairness statement"). The benign FP subset was never seen by a writer either.
- **No dev slice, no tuning.** No part of the dataset was used for development. The rules replayed are the files in
  this bundle; the FP run hashed them before and after and found them identical to the attack run's
  (evidence/fp/README.md). Everything in section 5 was looked at after the scores were final, and no rule changed
  afterwards.

## 3. Rules

| Technique | MMT | Snort 3 | Suricata 7 |
|---|---|---|---|
| T1046 scan, sweep, remote shell | 265 TCP port scan, 266 UDP port scan, 267 host sweep, 268 r-services | 1091001 closed-port RST burst, 1091002 nmap SYN window 1024, 1091003 rsh request | 1092001 nmap raw SYN, 1092002 RST/ACK burst |
| T1190 SQL injection | 269 | 1091010 URI, 1091011 body, 1091012 sqlmap UA, 1091013 MySQL error in reply | 1092010 URI, 1092011 body |
| T1203 Ares C2 | 270 agent request, 271 Server: Ares | 1091030 Server: Ares, 1091031 pop beacon, 1091032 hello beacon, 1091033 report/upload | 1092020 agent request, 1092021 Server: Ares |
| T1210 DVWA web attacks | 272 XSS, 273 command injection, 274 traversal, 275 login brute force | 1091020 XSS URI, 1091021 XSS body, 1091022 command injection, 1091023 traversal, 1091024 brute force (GET) | 1092030 XSS URI, 1092031 XSS body, 1092032 brute force GET, 1092033 brute force POST, 1092034 command injection |
| T1498.001 HTTP flood | 276 request rate | 1091050 LOIC header block, 1091051 SYN rate to web port | 1092040 LOIC header list + rate |
| T1498.001 TCP flood | 277 small-segment rate, 278 "U dun goofed" | 1091052 "U dun goofed", 1091053 non-HTTP data to web port | 1092041 "U dun goofed", 1092042 small-segment rate |

48 rules: mmt-rules/ (14 XML), rules/ (20 Snort rules, one file per sid), rules-suricata/ (14 Suricata rules, one
file per sid). evidence/replay/{snort,suricata}.rules are the concatenated files the replays loaded. Each rule
starts with an Attack / Signal / Sources / References header. All rules of an engine were loaded together on every
pcap; a pcap counts as detected whichever rule fired.

## 4. Results

### 4.1 Scoring

- **Detected**: at least one alert on the pcap (gid 1; no other gid fired in any run). This is the paper's
  per-incident unit (Table 4).
- **P-flow recall, strict**: a Type-P flow pair is hit if an alert carries its 5-tuple in either direction, with the
  alert time inside the flow's [start − 1 s, finish + 1 s].
- **P-flow recall, pair**: a Type-P flow is hit if an alert names the same unordered host pair, at any time. On the
  floods (10 attackers, one victim) this is degenerate, so strict is the figure to quote there.

The same definitions apply to every engine, ET included. Snort and Suricata report packets; MMT reports one alert
per incident or window, so strict recall under-counts MMT on its rate rules.

### 4.2 Per-technique detection, ours vs the paper's Table 4

Each of our cells is **detected / strict P-flow recall** (evidence/detection.csv), with the sids that fired. The
paper's cells cover **all** pcaps of the technique (● every pcap detected, ○ none, k/n partly); the pilot holds
1 or 2 of them.

| Capture | Snort 3 (ours) | Suricata 7 (ours) | MMT (ours) | Paper RS1 | RS2 | RS3 | RS4 | RS5 | RS6 |
|---|---|---|---|---|---|---|---|---|---|
| T1046_1 (T1046: 3 pcaps) | no / 0 | no / 0 | no / 0 | 2/3 | ● | ● | ● | ● | ● |
| T1190 HTTP1 (T1190: 5 pcaps) | yes / 0.780 (1091010, 1091013) | yes / 0.740 (1092010) | yes / 0.740 (269) | 4/5 | ● | ● | ● | ● | ● |
| T1203 (T1203: 1 pcap) | yes / 0.966 (1091020, XSS) | yes / 0.966 (1092030, XSS) | yes / 0.966 (272, XSS) | ● | ● | ● | ● | ● | ● |
| T1210 HTTP (T1210: 3 pcaps) | no / 0 | yes / 0.862 (1092033) | yes / 0.473 (275) | 2/3 | 1/3 | 2/3 | ● | ● | ● |
| T1498.001 HTTP (T1498: 8 pcaps) | yes / 0.0004 (1091051) | no / 0 | no / 0 | 3/8 | 2/8 | 3/8 | ● | ● | ● |
| T1498.001 TCP (T1498, as above) | no / 0 | no / 0 | no / 0 | 3/8 | 2/8 | 3/8 | ● | ● | ● |
| **Detected, any alert** | **3/6** | **3/6** | **3/6** | | | | | | |
| **Detected by the technique's own rule** | **2/6** | **2/6** | **2/6** | | | | | | |

The union of our three engines detects 4 of 6 (T1190, T1203, T1210, T1498.001-HTTP); by the technique's own rule it
detects 3 (T1190, T1210, T1498.001-HTTP).

- **T1190.** All three engines fire on the SQL injection requests: 39 alerts from the URI rules (MMT 269, Snort
  1091010, Suricata 1092010), plus 4 from Snort 1091013 on the MySQL error replies. Strict recall is 0.74–0.78; pair
  recall is 1.0.
- **T1203.** Every alert in every engine comes from an XSS rule written for T1210: 5,505 alerts on 112 of the 116 P
  pairs, identical in all three. No Ares rule fired. This is a detection of what the pcap holds (CIC-IDS2018's XSS
  attack, section 5), not of Ares, and it is not counted as a detection by the technique's own rule.
- **T1210.** Suricata 1092033 (POST with password=, 10 in 60 s) fired 6,027 times, MMT 275 (10 different passwords in
  60 s) 125 times. Snort's brute-force rule 1091024 reads only GET query strings and stayed silent. No XSS, command
  injection or traversal rule fired: the pcap is a login brute force (section 5).
- **T1498.001 HTTP.** Snort 1091051 (more than 50 SYNs per second from one source) fired 126 times, on 126 of the
  289,328 P pairs (pair recall 0.102). The LOIC header rules 1091050 and 1092040 and MMT's rate rule 276 did not fire;
  the flood averages about 7.7 new connections per second per attacker, below their rate thresholds, and why the
  header-block conditions did not match was not examined.
- **T1046_1 and T1498.001 TCP.** No rule of ours fired. Neither pcap holds the attack its metadata names (section 5).

### 4.3 ET Open re-run vs Table 4

Each cell is **detected / strict P-flow recall** (evidence/detection.csv); the check column is from
evidence/table4_compare.csv, comparing with the paper's RS2 (for et2-default and et-suricata) or RS5 (for et2-max).

| Capture | et2-default (RS2) | et2-max (RS5) | et2-max-nodeleted | et-suricata | Paper RS2 / RS5 | Check |
|---|---|---|---|---|---|---|
| T1046_1 | yes / 1.000 | yes / 1.000 | yes / 1.000 | yes / 1.000 | ● / ● | agrees (non-scan sids, section 5) |
| T1190 HTTP1 | yes / 0.420 | yes / 0.880 | yes / 0.480 | yes / 0.340 | ● / ● | agrees |
| T1203 | yes / 0.966 | yes / 0.991 | yes / 0.966 | yes / 0.966 | ● / ● | agrees |
| T1210 HTTP | no / 0 | yes / 0.988 | yes / 0.988 | no / 0 | 1/3 / ● | RS2 consistent (uncheckable per pcap); RS5 agrees (policy rule 2009004, deleted stubs) |
| T1498.001 HTTP | yes / 0.0002 | yes / 1.000 | yes / 0.0006 | yes / 0.0002 | 2/8 / ● | RS2 consistent (uncheckable); RS5 agrees (deleted stubs, see below) |
| T1498.001 TCP | yes / 0.0005 | yes / 1.000 | yes / 0.062 | yes / 0.0005 | 2/8 / ● | RS2 consistent (uncheckable); RS5 agrees (deleted stubs, see below) |
| **Detected** | **5/6** | **6/6** | **6/6** | **5/6** | | |

Wherever a Table 4 cell can be checked per pcap (the technique is ● in that column), our ET re-run agrees. Where the
paper's cell is partial (T1210 RS2 1/3, T1498 RS2 2/8), the pilot result is consistent with it but the paper does not
say which pcaps were caught. The rule sets differ from the paper's: ET Open of 2026-12-01, not the frozen Apr-2026
sets, which are not in the archive (section 1.1).

What fired (runs/<ruleset>/<pcap>/counts.tsv; messages from the ET rule files):

| Capture | ET default sids | Added by et2-max |
|---|---|---|
| T1046_1 | 2025644 "Possible Metasploit Payload Common Construct Bind_API (from server)", 2035480 "PE EXE Download over raw TCP" | 2000419, 2002749 (policy), 2012086 (deleted) |
| T1190 HTTP1 | 2010963, 2011037, 2016672, 2017337, 2017808 (SQL injection, SQL errors) | 2002749, 2009004, 2020506, deleted 2009219, 2009954 |
| T1203 | 2009714 "Script tag in URI Possible Cross Site Scripting Attempt" | 2002749, 2009004, deleted 2009219, 2009954 |
| T1210 HTTP | none | 2009004 "Login Credentials Possibly Passed in POST Data" (6,548), 2002749, deleted 2009219, 2009954 |
| T1498.001 HTTP | 2019348 "Terse HTTP GET Likely AnonMafiaIC DDoS tool" (63) | 2002749, deleted 2009219, 2009954 |
| T1498.001 TCP | 2014153 "High Orbit Ion Cannon (HOIC) Attack Inbound Generic Detection Double Spaced UA" (540) | 2002749, 2002828, 2002829, 2015526 (Googlebot UA), deleted 2009219, 2009954 |

et2-max's near-1.0 recall on the floods comes from two content-stripped stubs in emerging-deleted.rules, 2009219
and 2009954, which match any HTTP 200 response: 2009219 fires once per session, 1,074,363 times on the TCP flood.
et2-max-nodeleted removes them (TCP flood strict recall 0.062, HTTP flood 0.0006). The paper's RS5 is built the same
way ("all commented rules enabled"), so its detection may also include such stubs; we cannot check this without the
frozen rule files. The same caveat as for ours applies to ET's T1203 detection: it is the XSS rule 2009714.

### 4.4 Rules that fired on the attack side, per pcap

| Capture | Snort 3 | Suricata 7 | MMT |
|---|---|---|---|
| T1046_1 | — | — | — |
| T1190 HTTP1 | 1091010 ×39, 1091013 ×4 | 1092010 ×39 | 269 ×39 |
| T1203 | 1091020 ×5505 | 1092030 ×5505 | 272 ×5505 |
| T1210 HTTP | — | 1092033 ×6027 | 275 ×125 |
| T1498.001 HTTP | 1091051 ×126 | — | — |
| T1498.001 TCP | — | — | — |

Every alert of ours landed on a Type-P flow; none was off-flow or on a C or L flow (detection.csv).

### 4.5 False positives on a CSE-CIC-IDS2018 benign subset: FPR, FTTAR, GM

Subset (evidence/fp-subset/README.md): Wednesday 14-02-2018, the 204 per-host captures of the department subnets
172.31.64.0/24 and 172.31.65.0/24, 40,637,634 packets, about 10.4 h, **4,259,831 one-way flows** (5-tuple, ICMP on
type and id). That day's only attacks are FTP and SSH brute force against one server-room host, which is outside the
subset; a tshark check found 0 packets to or from the attacker and victim addresses. 28 corrupt captures were
repaired with pcapfix. Every alert on the subset is a false positive, as in the paper.

Metrics as in the paper: FPR = FP flows / benign flows; TPR = pcaps detected / 6; GM = √(TPR × (1 − FPR));
FTTAR = FP / TP, flow-correlated or raw alerts. From evidence/fp/summary.csv; the paper's rows are Table 5 as given
in the issue:

| Ruleset | Raw FP alerts | SIDs | FP flows | FPR | TPR | FTTAR flow | FTTAR raw | GM | FP flows × 18.47 (paper scale) | FTTAR raw at paper scale |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| snort (ours) | 412,631 | 3 | 47,730 | 0.0112 | 3/6 | 72.72 | 72.72 | 0.7031 | 881,743 | 1,343 |
| suricata (ours) | 3,758 | 1 | 1,768 | 0.000415 | 3/6 | 0.325 | 0.325 | 0.7070 | 32,661 | 6.00 |
| mmt (ours) | 3 | 2 | 3 | 0.0000007 | 3/6 | 0.00053 | 0.00053 | 0.7071 | 55 | 0.0098 |
| et2-default | 655,827 | 74 | 575,223 | 0.1350 | 5/6 | 110.4 | 106.7 | 0.8490 | 10,626,412 | 1,971 |
| et2-max | 3,200,001 | 189 | 1,603,577 | 0.3764 | 6/6 | 1.371 | 0.995 | 0.7897 | 29,623,762 | 18.37 |
| et2-max-nodeleted | 2,573,083 | 163 | 1,566,731 | 0.3678 | 6/6 | 27.41 | 17.43 | 0.7951 | 28,943,085 | 322.0 |
| et-suricata | 1,169,323 | 75 | 612,063 | 0.1437 | 5/6 | 197.1 | 190.6 | 0.8447 | 11,306,977 | 3,520 |
| *Paper RS2 (ET Open), full set* | *5,500,009* | *71* | *4,719,941* | *0.0600* | *51/110* | *1033.99* | *417.33* | *0.6602* | | |
| *Paper RS5 (ET Open max), full set* | *14,539,188* | *229* | *6,115,454* | *0.0777* | *110/110* | *67.75* | *39.53* | *0.9604* | | |

How to read it:

- **FPR is the comparable figure; FTTAR is not.** FP comes from 1/18.47 of the paper's 78,694,206 benign flows, and
  TP from 6 pcaps, not 110. The paper-scale columns multiply FP by 18.47 (= FPR × 78,694,206) and assume the other
  nine days and the server hosts behave like this subset.
- **This subset is noisier for ET than the paper's full set.** et2-default flags 13.5% of flows here against RS2's
  6.00%, and et2-max 37.6% against RS5's 7.77%. One ET rule, 2001330 (RDP response to an external host), accounts for
  436,111 FP flows, about 10.2% of the subset by itself: inbound RDP sessions from the Internet to the exposed EC2
  hosts, which the dataset labels benign. So "lower than ET" below means lower than ET on this subset.
- **Our FPRs are lower than ET default's** on the subset: 12× (Snort 3), 325× (Suricata) and about 190,000× (MMT).
  Our GM (about 0.70) is held down by TPR (3/6); ET's (0.79–0.85) by FPR.
- **Snort 3's FP count is one rule.** 1091053 (non-HTTP first data segment to a web port, written for the TCP flood)
  raised 411,438 of the 412,631 alerts and 47,254 of the 47,730 FP flows, in 188 of 204 captures: Windows TCP
  keep-alive probes, 1-byte segments every 10 s on idle HTTP connections. The other two sids, 1091001 and 1091011,
  account for 478 FP flows (evidence/fp/per_sid.csv). Requiring dsize:>1 would likely remove the keep-alive hits; it
  was not applied, because changing a rule after evaluation breaks the fairness rule. It is a follow-up.
- **Our FTTAR is not uniformly low.** At paper scale Snort 3's raw FTTAR is 1,343, the same order as et2-default's
  1,971, because of 1091053. Suricata (6.0) and MMT (0.0098) are the low ones. Our TP alerts are dominated by the
  T1203 XSS alerts for Snort 3 and MMT (5,505 of 5,674 and of 5,669); for Suricata they split between T1210 (6,027)
  and T1203 (5,505).
- **et2-max's FTTAR of 1.37 is not precision.** Its TP side is inflated by the deleted stubs 2009219 and 2009954 that
  fire on every HTTP 200 in the floods (3,217,269 raw TP alerts), which pushes FTTAR down; without them FTTAR is 27.4.
- **MMT is a lower bound.** In 70 of 204 captures mmt_sec_standalone dropped 569 reports of TCP payloads over its
  input.max_message_size (32,824 bytes), so those payloads were not passed to rules 269–278. The oversized segments
  checked were all TLS on :443, which the HTTP payload rules would not match anyway. This never happened on the
  attack pcaps.

Per-sid detail, the check on the 28 repaired captures (without them FPR changes by less than 5% for Snort 3 and the
ET sets) and the alert-to-flow mapping are in evidence/fp/README.md.

## 5. What the pilot pcaps contain (post-hoc)

Checked after the replays and scoring, with no rule changed afterwards. Two independent signals point the same way:
the signatures that fire (ET's as well as ours), and the capture time windows. captures.tsv records each pcap's first
and last packet time; at UTC−4 (the offset used in fp-subset/README.md) they fall exactly inside slots of the
CSE-CIC-IDS2018 attack schedule (Table 2 of https://www.unb.ca/cic/datasets/ids-2018.html, read 2026-12-02).

| Capture | Metadata says | Window (UTC−4) | CIC-IDS2018 schedule slot | Signatures that fire |
|---|---|---|---|---|
| T1046_1 | Network scanning and remote shell attempts (tool field: LOIC) | Thu 01-03 09:57 – 15:36 | Infiltration, 01-03 9:57–10:55 and 14:00–15:37 | ET 2025644 Metasploit bind payload, 2035480 PE EXE over raw TCP; no scan signature |
| T1190 HTTP1 | SQL Injection, DVWA | Thu 22-02 16:16 – Fri 23-02 15:17 | SQL Injection, 22-02 16:15–16:29 and 23-02 15:05–15:18 | SQL injection rules (ours and ET) |
| T1203 | Botnet attack, Ares | Thu 22-02 13:51 – Fri 23-02 14:09 | Brute Force-XSS, 22-02 13:50–14:29 and 23-02 13:00–14:10 | XSS only: ours (272, 1091020, 1092030) and ET 2009714 |
| T1210 HTTP | Web application attack, DVWA + Selenium | Thu 22-02 10:17 – Fri 23-02 11:02 | Brute Force-Web, 22-02 10:17–11:24 and 23-02 10:03–11:03 | login brute force: ours (275, 1092033) and ET 2009004 |
| T1498.001 HTTP | HTTP flood, LOIC | Tue 20-02 10:13 – 11:16 | DDoS attacks-LOIC-HTTP, 20-02 10:12–11:17 | ET 2019348 terse GET; ours 1091051 |
| T1498.001 TCP | TCP flood, LOIC | Wed 21-02 14:11 – 15:04 | DDOS-HOIC, 21-02 14:05–15:05 | ET 2014153 HOIC |

Findings:

- **T1203 is CIC-IDS2018's Brute Force-XSS attack, not the Ares botnet.** CIC-IDS2018's Bot traffic is on 02-03; this
  pcap spans the two XSS slots of 22–23 February. Our Ares rules, written from Ares's source as the metadata asked,
  cannot fire on it. Our T1203 "detections" are our T1210 XSS rules firing on XSS traffic: correct detection of the
  pcap's content, but not of the labelled technique. ET's T1203 detection in Table 4 has the same cause if the paper
  scored this same capture.
- **T1210 is CIC-IDS2018's Brute Force-Web attack**: DVWA driven by Selenium, as the metadata says, but only a login
  brute force over POST (T1110.001 under an exploitation label), not a mix of web attacks. Rules that read POST
  bodies (Suricata 1092033, MMT 275, ET 2009004) catch it; Snort 1091024 (GET only) and the XSS, command-injection
  and traversal rules do not.
- **The "TCP flood, LOIC" pcap is CIC-IDS2018's DDoS-HOIC attack**, an HTTP GET flood. Our TCP-mode rules look for
  LOIC's message or non-HTTP data and cannot fire; the flood averages about 33 new sessions per second per attacker
  (1,074,363 sessions counted by et2-max sid 2009219, 3,231 s, 10 attackers), below 1091051's 50 SYNs per second.
- **T1046_1 is from CIC-IDS2018's Infiltration day and holds no scan.** Its CSV has two flows, two TCP sessions from
  different client ports to the same port 31337: a C flow labelled T1071 (71 s) and the single P flow (4,675 s),
  checked in the flow CSV on the replay host. ET's detection rests on a Metasploit bind-payload signature and an EXE download, so ET's "agrees with Table 4"
  for T1046 holds for reasons unrelated to service discovery. The metadata's tool field, LOIC, fits neither.
- **T1498.001 HTTP is the LOIC HTTP flood**, as labelled. Its rate per attacker (about 7.7 new connections per second
  on average: 289,328 pairs, 3,774 s, 10 attackers) is below most of our per-source thresholds; Snort 1091051 crossed
  its own in bursts only.
- **Label and count problems.** The two flood CSVs have no Type values. The TCP-flood CSV holds 659,764 flow pairs
  while the pcap has about 1.07M HTTP sessions (et2-max 2009219 fires 1,074,363 times; Attack_pcaps.csv lists 1,074,379
  flows), and its #Attack_flows, 524,287 = 2^19 − 1, looks truncated; about 39% of et2-max's TCP-flood alerts (882,966 of 2,283,995,
  detection.csv alerts_off_flow) fall on 5-tuples outside any CSV flow's time window. Attack_pcaps.csv counts do not match the CSVs: T1190 lists 77/76 against
  50 P pairs, T1203 116/112 against 116, T1210 260/236 against 260, T1046_1 2/2 against 1 P + 1 C.

## 6. Limits

- **6 pcaps, 5 techniques.** The published archive holds 6 of 110 pcaps, all CIC2018-derived. No conclusion about the
  paper's 76 techniques follows from this pilot, and the 97 "New" captures, where the paper finds the real gaps of the
  default rule sets, were not available.
- **Metadata vs content.** Three of the six pcaps (T1046_1, T1203, T1498.001-TCP) do not contain the attack their
  metadata names (section 5). The writers followed the metadata, as the fairness rule requires, so their rules target
  nmap scans, Ares and LOIC TCP mode, which are not in the captures. A fourth, T1210, matches its metadata (DVWA driven
  by Selenium) but holds only one kind of web attack, a password brute force, so the XSS, command-injection and
  traversal rules written for it had nothing to match.
- **No frozen rule sets.** The ET baselines use ET Open 11346 (2026-12-01), 52,996 and 71,918 rules, against the
  paper's 36,658 and 64,762. Talos (RS1, RS4) was not run.
- **FP subset.** One day of ten, department hosts only (no server-room hosts, which our web rules target), 28
  repaired captures. Only the full 78.7M-flow set is directly comparable with Table 5.
- **Lab traces.** LOIC was re-implemented from source by all three writers; DVWA was stood in for by nginx in the
  Suricata and MMT labs; MMT 267 and 268 were tested on crafted traces. rulegen/*.md lists the skill steps each writer
  did not run (mmt-security check/ registration, some register_test.sh registrations).
- **Thresholds were not tuned on any benign corpus** other than the writers' lab traces; 1091053 shows the cost.

## 7. Acceptance criteria (issue #91)

| Criterion | Status |
|---|---|
| Bundle with report.md, rules per technique (MMT XML, Snort 3, Suricata 7), evidence, reproduction; no dataset pcaps or flow CSVs committed | Done. No dataset pcap, flow CSV, per-flow or per-tuple table, or alert sample is committed |
| At least 20 techniques, choice explained, no-signal techniques listed | **Not met**: 5 techniques / 6 pcaps. Blocked by the incomplete archive (section 1.1); every available pcap was used |
| Per-technique table: detected per engine and Type-P recall, next to the paper's RS1–RS6 | Done for the pilot (section 4.2) |
| ET Open default/max re-run reproduces the paper's per-technique detection, or differences explained | Partly: current ET Open, not the frozen sets, on 6 pcaps; agrees wherever checkable (section 4.3) |
| FPR and FTTAR on a documented CSE-CIC-IDS2018 benign subset, same definitions (GM, FTTAR) | Done, with the caveats of section 4.5 |
| Rules not developed on the dataset pcaps (stated) | Done (section 2) |
| Dataset and paper cited | Done (below) |
| examples/README.md lists the run | Done |

The site case-study page (landing-page/attack-us26.html) shows aggregate results only, generated from evidence/, with the dataset, paper and CSE-CIC-IDS2018 cited; it copies no dataset content. Whether CC BY-NC-ND 4.0 permits it on a product site has not been confirmed with the authors.

## 8. Reproduction

```bash
# on lg-remote (Linux); never on macOS. Paths are the defaults in evidence/scripts/env.sh.
mkdir -p ~/datasets/attack-us26 && cd ~/datasets/attack-us26
curl -L -o NetworkEnterprise-US26.tar.gz \
  https://idus.us.es/server/api/core/bitstreams/a77a8ff5-2c7c-4735-8827-3833147f5d10/content
sha256sum NetworkEnterprise-US26.tar.gz   # dbcfafe29332185182c2585ab5d1a3b4e13467ecfbeda08592422e491eba87cb
tar xzf NetworkEnterprise-US26.tar.gz
cd <repo>/examples/2026-12-02-attack-us26/evidence/scripts && . ./env.sh
docker build -t attack-us26/snort2:2.9 -f snort2.Dockerfile .
bash prep.sh                                  # captures.tsv, flows_profile.tsv
bash et_prep.sh                               # ET Open baselines, Snort 2 conf -> evidence/et-open/
bash build_mmt.sh                             # compile mmt-rules/*.xml
tmux new -d -s att-base "PAR=2 bash run_all.sh et2-default et2-max et-suricata"
tmux new -d -s att-ours "PAR=2 bash run_all.sh snort suricata mmt"
bash score_all.sh                             # detection.csv, scores.csv, counts.tsv
python3 -I table4.py "$ATT_EXP/detection.csv" > "$ATT_BUNDLE/evidence/table4_compare.csv"
bash collect.sh                               # committable outputs into the bundle
# benign subset (evidence/fp-subset/README.md): download, repair, verify, count flows
ROOT=~/datasets/cic-ids2018-benign bash ../fp-subset/prepare_fp.sh all
tmux new -d -s att-fp "PAR=6 bash fp_run.sh"  # 1,224 replays, about 60 min
python3 -I fp_score.py                        # evidence/fp/{summary,per_sid,denominators}.csv
```

The rule writers' lab runs are in lab/{mmt,snort,suricata}/ with their own runners (run_tests.sh, test_rules.sh)
and outputs.

## 9. Bundle

| Path | Contents |
|---|---|
| mmt-rules/, rules/, rules-suricata/ | The 48 generated rules |
| rulegen/{mmt,snort,suricata}.md | Per-engine notes: fairness statement, sources, signals, thresholds, lab results, unattended questions |
| lab/{mmt,snort,suricata}/ | cyberlab missions, crafted-trace generators, lab pcaps (each under 1 MB, none from the dataset) and test outputs |
| evidence/scripts/ | The harness (README.md lists every script) |
| evidence/replay/{snort,suricata}.rules | The concatenated rule files the replays loaded |
| evidence/captures.tsv, evidence/flows_profile.tsv | Per-pcap metadata and per-CSV parse stats (no addresses) |
| evidence/detection.csv, evidence/scores.csv | Detection and P-flow recall per (ruleset, pcap) |
| evidence/table4_compare.csv | ET re-run vs the paper's Table 4 |
| evidence/runs/<ruleset>/<pcap>/ | counts.tsv (per-sid counts) and status per replay |
| evidence/et-open/ | ET ruleset ids, hashes, load logs, disabled rules |
| evidence/fp-subset/ | The benign subset: selection, benign checks, flow count, hash manifests, scripts |
| evidence/fp/ | FPR, FTTAR, GM (summary.csv), per-sid FP counts, denominators, TP inputs |

Not committed (CC BY-NC-ND 4.0, or containing addresses): the dataset pcaps and flow CSVs, alert tables, tuples,
engine logs and alert samples. They stay on the replay host.

## Citation

- Dataset: J. Muñoz-Calle, R. Estepa Alonso, A. Estepa Alonso, J. E. Díaz-Verdejo, "MITRE ATT&CK Enterprise network
  attack PCAPNG dataset" (NetworkEnterprise-US26), Universidad de Sevilla, 2026, DOI 10.12795/11441/188391,
  https://idus.us.es/handle/11441/188391. CC BY-NC-ND 4.0: used for research only; no part of it is redistributed here.
- Paper: J. Muñoz-Calle, R. Estepa, A. Estepa, J. Díaz-Verdejo, "Detection capability and operational usability of
  network IDS Snort: A study based on MITRE ATT&CK framework", *Computers & Security* 172 (2027) 105189.
- CSE-CIC-IDS2018: I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset
  and Intrusion Traffic Characterization", ICISSP 2018. A Realistic Cyber Defense Dataset (CSE-CIC-IDS2018), accessed
  2026-12-02 from https://registry.opendata.aws/cse-cic-ids2018.
