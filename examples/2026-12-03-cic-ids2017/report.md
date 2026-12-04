# CIC-IDS2017 Thursday: SecRuleGen rules vs the Snort/Suricata results of Asad, Adhikari & Gashi (IJIS 2024)

Issue [#90](https://github.com/montimage-projects/security-rule-generator/issues/90). Rules for **mmt-security**,
**Snort 3** and **Suricata 7**, written by the three generator skills from the public description of the Thursday
2017-07-06 attacks (web brute force, XSS, SQL injection, infiltration), replayed on the full Thursday pcap (9,322,025
packets) and scored per flow against the original CIC labels (458,968 flows, the same 456,752 benign / 2,216 malicious
as Asad et al. Table 2) and the CNS2022 corrected labels (362,076 flows). Current ET Open (on Suricata 7, on Snort 3
through snort2lua and on Snort 2.9.20) and the Snort 3 community ruleset went through the same scorer as a 2026
baseline next to Asad's 2017–2020 numbers.

**Result: COMPLETE** (every acceptance criterion is met, section 9; the detection results are mixed). On the
**CNS2022 labels**, with strict 5-tuple attribution, our Snort 3 rules reach sensitivity **0.9616** at specificity
**0.9940**, our Suricata rules **0.9743 / 0.9936**, against **0.0021 / 0.9973** for ET Open on Suricata and **0.0024 /
0.9938** for ET Open on Snort 3. On CNS2022 the internal portscan is 71,767 of the 71,907 malicious flows, so these
figures mostly measure the scan rules. **Without the portscan**, strict sensitivity is 0.7357 (our Snort 3), 0.7286
(our Suricata) and 0.3214 (our MMT), against 0.3000 (ET Suricata) and 0.1857 (ET Snort 3). MMT reports one alert per
incident (rule 292 raises one alert per host pair and 5 s, while Snort and Suricata alert per packet), so strict
scoring under-counts it even with every alert matched to its exact pcap frame (section 2.2): with host-pair attribution MMT scores
0.9986 / 0.9892 on CNS2022. On the **original labels**, the comparison with Asad's numbers, the picture flips. The
original labels call the internal portscan benign, so our scan rules' 64k scan flows count as false positives: our
Snort 3 scores 0.1191 / 0.8589 strict and 0.9779 / 0.8485 with pair attribution. ET Suricata scores 0.0289 / 0.9971
strict and 0.3118 / 0.8618 pair. No attribution reproduces Asad's Suricata ≈0.86 / ≈0.95: his alert-to-flow mapping is
not stated, and 68% of the original malicious flows are the brute force, on which no 2026 ET Open rule fires (section
5.4). Weak spots: none of our Windows Meterpreter stage rules fired on Thursday (only MMT 289, the Python stage, fired once, on a Mac flow). On the Windows Vista infiltration our Snort 3
and Suricata rules score 0 under every attribution, while ET and the community ruleset catch it with cmd.exe banner rules.
All numbers are from evidence/scores.csv and evidence/per_attack.csv unless another file is named.

## How the attack works and how the rule detects it

_Condensed from the rule headers and the writers' notes in rulegen/{mmt,snort,suricata}.md, which have the full
per-engine text, lab counts and sources. Written after the replays; no rule changed. What each rule scored on Thursday is
in section 5._

### Rules 285, 1093001, 1093002, 1093003, 1093004, 1094001, 1094002 and 1094003 — Web Attack – Brute Force (DVWA login)

**Attack.** A Selenium-driven browser submits DVWA's login forms again and again for one account with the next password
from a list. The Brute Force page takes GET username/password/Login and answers "Username and/or password incorrect.";
login.php takes a POST with a CSRF user_token and answers "Login failed". DVWA at security low has no lockout. The CIC
description gives about 40 minutes.

**Signal.** Many requests carrying a password= field from one client to one server in a short window, or many failure
pages back to one client. A person logs in once or retries a typo or two.

**Rule logic.** MMT 285: 10 *distinct* password values per (source, server) in a 300 s tumbling window, from the
normalised request line and body (POST body joined across segments), one alert per pair and window. Snort 1093001 (URI)
and 1093002 (POST body): password= plus a user field, more than 10 in 60 s by source. 1093003 ("password incorrect") and
1093004 ("Login failed"): more than 5 failure pages in 60 s to one client. Suricata 1094001 (GET URI) and 1094002 (POST
body): password=, 10 in 120 s by source. 1094003: DVWA's failure text, 10 in 300 s to one client.

**Look-alikes.** Users with typos and password managers stay under the thresholds in the labs. Many users behind one NAT
address, load tests and bulk sign-ups can cross them.

**Evasions.** Guessing slower than the threshold, many source addresses, other field names, other failure texts, HTTPS.

**Sources.**
- Attack: https://github.com/digininja/DVWA/blob/master/vulnerabilities/brute/source/low.php — the brute-force page: GET username/password/Login, no lockout
- Attack: https://capec.mitre.org/data/definitions/49.html — password brute forcing
- Attack: https://github.com/digininja/DVWA/blob/master/login.php — POST login with user_token, "Login failed"
- Attack: https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing
- Detection: https://attack.mitre.org/techniques/T1110/001/ — detect many failed authentication attempts from one source
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET POLICY Login Credentials Possibly Passed in URI / POST Data (sids 2009001, 2009004: one-shot, no rate)

**References.**
- ATT&CK: T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing
- CAPEC: CAPEC-49 https://capec.mitre.org/data/definitions/49.html — Password Brute Forcing; CAPEC-112 https://capec.mitre.org/data/definitions/112.html — Brute Force
- CVE: none found — searched: the ATT&CK and CAPEC pages fetched in this run name no CVE, and DVWA is vulnerable by design

### Rules 286, 1093010, 1093011, 1094010 and 1094011 — Web Attack – XSS

**Attack.** The browser puts HTML/script into parameters DVWA writes back unescaped: xss_r name (reflected, GET), the
xss_s guestbook (stored, POST) and xss_d default (DOM).

**Signal.** Script markup in the decoded request URI or form body: a script tag, a javascript: URL, an on-event handler
inside a tag, iframe/svg, document.cookie. Ordinary parameters carry text.

**Rule logic.** MMT 286: request line and body URL-decoded twice and lower-cased, scanned for the tokens and a tag
followed by an onEVENT= handler; one alert per matching segment. Snort 1093010 (http_uri pcre) and 1093011
(http_client_body). Suricata 1094010 (http.uri) and 1094011 (url-decoded x-www-form-urlencoded body). No thresholds.

**Look-alikes.** "I <3 this lab", names with quotes, prose that mentions "javascript" or "onload" stay silent in the labs.
Rich-text editors posting real HTML would fire.

**Evasions.** HTML entities, double encodings, split payloads, headers/JSON bodies, HTTPS.

**Sources.**
- Attack: https://owasp.org/www-community/attacks/xss/ — reflected and stored XSS, script and event-handler vectors
- Attack: https://github.com/digininja/DVWA/blob/master/vulnerabilities/xss_r/source/low.php — the reflected parameter
- Attack: https://github.com/digininja/DVWA/blob/master/vulnerabilities/xss_s/source/low.php — stored sink
- Attack: https://github.com/digininja/DVWA/blob/master/vulnerabilities/xss_d/index.php — DOM sink
- Attack: https://attack.mitre.org/techniques/T1059/007/ — Command and Scripting Interpreter: JavaScript
- Detection: https://github.com/coreruleset/coreruleset/blob/main/rules/REQUEST-941-APPLICATION-ATTACK-XSS.conf — OWASP CRS XSS patterns (script tags, event handlers, javascript: URIs)

**References.**
- ATT&CK: T1059.007 https://attack.mitre.org/techniques/T1059/007/ — Command and Scripting Interpreter: JavaScript; T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise; T1190 https://attack.mitre.org/techniques/T1190/ — Exploit Public-Facing Application
- CAPEC: CAPEC-63 https://capec.mitre.org/data/definitions/63.html — Cross-Site Scripting (XSS); CAPEC-591 https://capec.mitre.org/data/definitions/591.html — Reflected XSS; CAPEC-592 https://capec.mitre.org/data/definitions/592.html — Stored XSS; CAPEC-588 https://capec.mitre.org/data/definitions/588.html — DOM-Based XSS
- CVE: none found — searched: the ATT&CK and CAPEC pages fetched in this run, DVWA is vulnerable by design

### Rules 287, 1093020, 1093021, 1094020, 1094021 and 1094022 — Web Attack – SQL Injection

**Attack.** DVWA builds SELECT first_name, last_name FROM users WHERE user_id = '$id' from the id parameter and prints
MySQL errors. The attacker closes the quote and appends tautologies, UNION SELECT, ORDER BY, sleep() or substring tests,
in a burst of about 2 minutes.

**Signal.** SQL grammar after a closing quote or number in the request (quote+OR/AND, UNION SELECT, a quote then a
comment, information_schema, sleep/benchmark), and the MySQL "You have an error in your SQL syntax" reply.

**Rule logic.** MMT 287: normalised request (comments removed) checked for the tokens and tautologies, one alert per
segment. Snort 1093020 (http_uri pcre) and 1093021 (file_data, the MySQL error). Suricata 1094020 (http.uri), 1094021
(form body) and 1094022 (error reply). All one-shot, so a 2-minute burst is caught from its first request.

**Look-alikes.** O'Brien, "union station", "it's 1=1 fun" are silent in the labs. SQL consoles and applications that
leak SQL errors for their own bugs would fire.

**Evasions.** Comment-split keywords, CHAR()/hex building, numeric injection without listed keywords, JSON bodies, HTTPS.

**Sources.**
- Attack: https://owasp.org/www-community/attacks/SQL_Injection — tautologies, UNION queries, comments
- Attack: https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli/source/low.php — the id parameter pasted into the query
- Attack: https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli_blind/source/low.php — blind variant
- Attack: https://attack.mitre.org/techniques/T1190/ — Exploit Public-Facing Application
- Detection: https://github.com/coreruleset/coreruleset/blob/main/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf — OWASP CRS SQL injection patterns
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET WEB_SERVER SQL Errors in HTTP 200 Response (error in your SQL syntax), sid 2016672; per-application UNION SELECT rules

**References.**
- ATT&CK: T1190 https://attack.mitre.org/techniques/T1190/ — Exploit Public-Facing Application
- CAPEC: CAPEC-66 https://capec.mitre.org/data/definitions/66.html — SQL Injection; CAPEC-7 https://capec.mitre.org/data/definitions/7.html — Blind SQL Injection
- CVE: none found — searched: the ATT&CK and CAPEC pages fetched in this run, DVWA is vulnerable by design

### Rules 288, 289, 290, 291, 1093040, 1093041, 1093042, 1093043, 1094030 and 1094031 — Infiltration: Metasploit on the Vista and the Mac

**Attack.** The Vista victim runs a downloaded file and the Mac opens "Cool disk", each holding a Metasploit reverse_tcp
stager. It connects to the attacker's multi/handler, which sends the Meterpreter stage: on Windows a 4-byte length and
the metsrv DLL whose DOS header is overwritten with a bootstrap that calls its ReflectiveLoader. For Python, a 4-byte
length and the stage (plain meterpreter.py source in 2017-era Metasploit 4.x, base64 of zlib in 6.x). For macOS x64, a
mid-stager. The attacker then drives the session (XOR-obfuscated TLV packets) or a plain cmd.exe shell.

**Signal.** Server-pushed bytes with no application protocol: "MZ" followed by the x86 bootstrap (E8 00 00 00 00 5B 52 45
55 89 E5) or the x64 one (41 52 55 48 89 E5); a lone 4-byte length then Python Meterpreter; a Meterpreter TLV header
that de-XORs with its own key; the "Microsoft Windows [Version" cmd.exe banner from a non-service port.

**Rule logic.** MMT 288: the x86/x64 bootstraps at the segment head, after a length, or in the first 1024 bytes. 289:
4-byte big-endian length followed by base64 zlib or meterpreter.py source with Meterpreter markers (both the 2017 and
the current form). 290: de-XORed TLV header (Metasploit 4.x and 5/6 layouts), one alert per connection direction and
60 s. 291: cmd.exe banner from a source port above 1023. Snort 1093040/1093041 (x86/x64 bootstrap, depth 17/26), 1093042
("eNr" plus 1,000 base64 chars, the current Python form only), 1093043 (osx mid-stager). Suricata 1094030/1094031 (x86/
x64 bootstrap content). No thresholds.

**Look-alikes.** Genuine PE downloads (MZ 90 00), length-prefixed file services, telnet on port 23 are silent in the
labs. Other tools built on the same reflective loader (e.g. Cobalt Strike) match.

**Evasions.** Stage encoding, TLS/HTTP transports, stageless payloads, a custom loader. Snort 1093042 misses the 2017
plain-source Python stage, as its writer noted.

**Sources.**
- Attack: https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/windows/meterpreter_loader.rb — asm_invoke_metsrv: the x86 bootstrap patched over the DOS header
- Attack: https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/windows/x64/meterpreter_loader.rb — the x64 bootstrap (MZ = pop r10)
- Attack: https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/windows.rb — handle_intermediate_stage sends the stage length first
- Attack: https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/python/reverse_tcp.rb — stager reads the big-endian length and exec()s the stage; handler sends [length].pack(N)
- Attack: https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/python/meterpreter_loader.rb — the stage is meterpreter.py with values patched in
- Attack: https://github.com/rapid7/metasploit-payloads/blob/8c9c38ba4b89c88052125fecdb34f77ed9345077/python/meterpreter/meterpreter.py — the 2017 Python Meterpreter source (first lines, has_windll, urllib_imports, packet XOR)
- Attack: https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/rex/post/meterpreter/packet.rb — to_r: XOR key packed N, packet XORed with the key; PACKET_TYPE_* and TLV_META_TYPE_* values
- Attack: https://docs.metasploit.com/docs/using-metasploit/advanced/meterpreter/meterpreter-transport-control.html — the session runs over the stager's TCP transport
- Attack: https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/windows/reverse_tcp.rb — the reverse_tcp connection the shell runs over
- Attack: https://attack.mitre.org/techniques/T1059/003/ — Windows command shell
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/windows/meterpreter_loader.rb — x86 MZ bootstrap patched into the DOS header
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/windows/x64/meterpreter_loader_x64.rb — x64 MZ bootstrap
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/python/reverse_tcp.rb — big-endian length, exec(zlib.decompress(base64.b64decode(d)))
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/modules/payloads/stages/osx/x64/meterpreter.rb — osx mid-stager (mmap, recvfrom) then the Mach-O
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/stager.rb — the handler sends the stage over the connection
- Attack: https://attack.mitre.org/techniques/T1095/ — Non-Application Layer Protocol
- Detection: https://attack.mitre.org/techniques/T1105/ — network intrusion detection signatures for tool transfer
- Detection: https://attack.mitre.org/techniques/T1095/ — analyze packet contents for protocols that do not follow the expected standards
- Detection: https://attack.mitre.org/techniques/T1059/003/ — monitor command-line activity and shells attached to network connections
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET ATTACK_RESPONSE Metasploit/Meterpreter - Sending metsrv.dll to Compromised Host (2009581, 2010454; 0 alerts on these stages)
- Detection: https://github.com/rapid7/metasploit-framework — lib/msf/core/payload/windows/meterpreter_loader.rb (asm_invoke_metsrv bootstrap)

**References.**
- ATT&CK: T1105 https://attack.mitre.org/techniques/T1105/ — Ingress Tool Transfer; T1204.002 https://attack.mitre.org/techniques/T1204/002/ — User Execution: Malicious File; T1059.006 https://attack.mitre.org/techniques/T1059/006/ — Command and Scripting Interpreter: Python; T1095 https://attack.mitre.org/techniques/T1095/ — Non-Application Layer Protocol; T1571 https://attack.mitre.org/techniques/T1571/ — Non-Standard Port; T1059.003 https://attack.mitre.org/techniques/T1059/003/ — Command and Scripting Interpreter: Windows Command Shell
- CAPEC: none found — searched: fetch_intel.py --capec for T1105 and T1204.002 against the MITRE CAPEC STIX bundle, no attack pattern is mapped
- CVE: none found — searched: the ATT&CK pages fetched in this run; the victim runs the file itself, no vulnerability is exploited

### Rules 292, 293, 294, 1093030, 1093031, 1093032, 1093033, 1093034, 1093035, 1094040, 1094041 and 1094042 — Infiltration: internal portscan from the Vista

**Attack.** From the compromised Vista the attacker runs a portscan and nmap (SYN scan, OS detection, version/NSE scans)
against all internal clients.

**Signal.** One internal source reaching many ports of a host in seconds; closed ports answering with RST/ACK seq 0
(RFC 9293 3.10.7.1); nmap's raw SYNs with window 1024 and only an MSS option; impossible OS-probe flag sets (T3
SYN+FIN+PSH+URG, ECN SYN+ECE+CWR window 3); the NSE User-Agent; an ARP sweep of the /24.

**Rule logic.** MMT 292: 20 distinct ports per internal (source, destination) in 5 s, one alert per pair and window.
293: resets to one host from 10 distinct internal hosts in 10 s. 294: ARP requests for 30 targets in 5 s. Snort 1093030
(window 1024, more than 20 in 2 s), 1093031 (RST/ACK seq 0, more than 30 in 3 s to the scanner), 1093032 (SYN fan-out
over 100 in 5 s), 1093033/1093034 (T3, ECN probes), 1093035 (NSE User-Agent). All internal rules are $HOME_NET ->
$HOME_NET. Suricata 1094040 (window 1024 + MSS-only header, 10 in 5 s), 1094041 (RST/ACK seq 0, 20 in 5 s to one host),
1094042 (T3).

**Look-alikes.** Page loads and retries stay silent in the labs. IT vulnerability scanners, busy proxies and NAT
gateways inside HOME_NET would fire.

**Evasions.** Slow timing (-T0/-T1), filtered hosts (no resets), custom NSE User-Agent, scans spread over sources.

**Sources.**
- Attack: https://nmap.org/book/man-port-scanning-techniques.html — what -sS, -sT, -sF and -sX send
- Attack: https://capec.mitre.org/data/definitions/287.html — TCP SYN scan
- Attack: https://capec.mitre.org/data/definitions/292.html — host discovery
- Attack: https://nmap.org/book/man-host-discovery.html — ARP ping is the default host discovery on a local Ethernet network
- Attack: https://github.com/nmap/nmap/blob/master/osscan2.cc — OS probe flags and windows (prbWindowSz)
- Attack: https://github.com/nmap/nmap/blob/master/tcpip.cc — raw probes built with window 1024
- Attack: https://github.com/nmap/nmap/blob/master/nselib/http.lua — NSE User-Agent
- Attack: https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- Detection: https://attack.mitre.org/techniques/T1046/ — rapid connections to multiple services within a time window
- Detection: https://attack.mitre.org/techniques/T1018/ — detect a host contacting many systems in a short time
- Detection: https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1 — a closed port answers <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET SCAN NMAP -sS window 1024 (2009582), GPL SCAN nmap fingerprint attempt, ET SCAN Nmap Scripting Engine User-Agent Detected
- Detection: https://raw.githubusercontent.com/nmap/nmap/master/nmap.h — TCP_SYN_PROBE_OPTIONS "\x02\x04\x05\xb4" (MSS 1460); tcpip.cc th_win = htons(1024)
- Detection: https://www.rfc-editor.org/rfc/rfc9293.txt — section 3.10.7.1: a SYN to a closed port is answered with <SEQ=0>...<CTL=RST,ACK>
- Detection: https://nmap.org/book/osdetect-methods.html — the T-series OS-detection probes (confirmed on the lab trace, nmap 7.95 -O)

**References.**
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery; T1018 https://attack.mitre.org/techniques/T1018/ — Remote System Discovery
- CAPEC: CAPEC-300 https://capec.mitre.org/data/definitions/300.html — Port Scanning; CAPEC-287 https://capec.mitre.org/data/definitions/287.html — TCP SYN Scan; CAPEC-292 https://capec.mitre.org/data/definitions/292.html — Host Discovery; CAPEC-301 https://capec.mitre.org/data/definitions/301.html — TCP Connect Scan; CAPEC-312 https://capec.mitre.org/data/definitions/312.html — Active OS Fingerprinting
- CVE: none found — searched: the ATT&CK and CAPEC pages fetched in this run; scanning exploits no vulnerability

## 1. Dataset and provenance

| | |
|---|---|
| Dataset | CIC-IDS2017 (Sharafaldin, Habibi Lashkari, Ghorbani, ICISSP 2018), Thursday 2017-07-06 only, as in Asad et al. |
| Download | Official CIC registration form (cicresearch.ca download.php), not a mirror (evidence/versions.md) |
| pcap | Thursday-WorkingHours.pcap, 8,302,500,180 bytes, 9,322,025 packets, 2017-07-06 11:58:58 – 20:04:44 UTC; md5 043d37cd08de4e165a5498d0d6564a65 (matches CIC's .md5), sha256 38f8b1bb276849bf1721f7c4de22bebfa7f59a74e52286d4c0a37edbb118fe01 (matches four public mirrors) |
| Original labels | GeneratedLabelledFlows.zip, md5 5ca3f8f69e3514950681615824149973 (matches CIC's .md5), sha256 7bdbef286f8893f31c6db12105fa097fa5c2dcc6733179037a08129d150ea27a; the Morning-WebAttacks and Afternoon-Infilteration CSVs |
| Corrected labels | CNS2022 (Liu, Engelen, Lynar, Essam, Joosen, IEEE CNS 2022) CICIDS2017_improved.zip, md5 2934bd5cdf0f8882ce82f83da0a12c79, sha256 97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883 (no published checksum); thursday.csv sha256 78a4d11eaf473d099e30e71ddb01e0f38218e844c0a9cdd36602145d674af482 |
| Network | From the issue's map: victims 192.168.10.0/24, web server 192.168.10.50 reached through NAT as 172.16.0.1, attacker 205.174.165.73 |

### 1.1 Label sets (evidence/labels/)

| Label set | Rows | Benign | Malicious | Notes |
|---|---:|---:|---:|---|
| Original (orig) | 458,968 | 456,752 | 2,216 | 1,507 brute force, 652 XSS, 21 SQLi (all 172.16.0.1 -> 192.168.10.50:80), 36 infiltration (all 192.168.10.8 -> 205.174.165.73:444); orig_labels.csv, orig_classes.csv |
| CNS2022 (cns, primary) | 362,076 | 290,169 | 71,907 | Attempted -> benign. 71,767 "Infiltration - Portscan" from 192.168.10.8; cns_labels.csv, cns_classes.csv |
| cns-attempted-attack | 362,076 | 288,172 | 73,904 | The 1,997 Attempted rows counted as malicious (sensitivity check) |
| cns-excl-portscan | 290,309 | 290,169 | 140 | The 71,767 portscan rows left out |

The original split reproduces Asad's Table 2 exactly (summary.csv: match Asad = 1). Quirks handled by labels.py:
288,602 all-empty rows dropped from the morning CSV, 143 exact duplicate rows kept, no timestamp carries seconds, 15
negative durations set to 0 (summary.csv). In CNS2022, 1,292 of 1,365 brute-force flows, 655 of 673 XSS flows, 5 of 18
SQLi flows, 16 of 31 Vista flows and 26 of 30 Mac flows are "Attempted" (cns_classes.csv).

## 2. Method

### 2.1 Time offsets

Measured, not assumed (evidence/labels/offsets.csv, label time minus pcap SYN time on TCP flows whose 5-tuple is unique
in both): for the original labels, 49,491 matched flows, all between −10,860 s and −10,800 s (median −10,829.7 s; −180
min 24,931, −181 min 24,560). **Original = local time UTC−3 (ADT), truncated to the minute.** For CNS2022, 81,528
matched flows at exactly 0 s: **CNS2022 = UTC.** The scorer converts the original labels to UTC and gives them a window
of [minute, minute + 60 s + duration].

### 2.2 Attributions (evidence/scripts/score.py)

- **strict**: the alert's exact or reversed 5-tuple, with the alert time inside the flow window ±1 s.
- **pair**: every flow on the same unordered host pair whose window overlaps the alert time ±60 s.
- **pair-anytime**: every flow on the same host pair at any time (TII-SSRC-23's "pair"). Asad et al. do not state their
  mapping (labels/asad_method_notes.txt), so this loosest reading brackets it from above.
- **MMT tuples from the pcap** (issue #120). mmt-security prints only the attributes a rule reads, so some alerts lack
  ports (rules 291, 292). Every event of an MMT alert also carries `counter`, the packet number (mmt-security
  `main_sec_standalone.c`: `msg->counter = pkt->packet_id`). evidence/scripts/mmt_frames.py reads those frames from the
  pcap and takes the alert's tuple from the frame of its latest event. Guard: each event's timestamp must equal its frame's
  timestamp to the microsecond, or the lane fails. On Thursday all 2,026 events of the 1,013 alerts matched (runs/mmt/run.log).
  Before this, 67 alerts had no port: strict TPR was 0.0284 (orig) and 0.0006 (CNS2022), now 0.0311 and 0.0016; pair
  and pair-anytime are unchanged. The guard counts are now also written to each run's status (`frames_*` keys); the
  committed runs/mmt/status predates that change, so its counts are in runs/mmt/run.log (events_ok=2026
  events_ts_mismatch=0).
- Only gid-1 alerts are scored. Every replay had to read 9,322,025 packets (packets_ok); MMT counts messages, so its row
  says n/a.
- **Scorer ceilings** (labels/scorer_validation.csv). A perfect alert set built from the original labels reaches TPR 1
  and orig-strict TNR 0.9964 (1,661 benign rows share a 5-tuple and window with malicious rows). A perfect set built from
  CNS2022 reaches CNS-strict TNR 0.9992, and scores **TPR 0.0903 / TNR 0.8549 on the original labels** (strict). That is
  where any detector of the CNS2022 attacks lands on the original labels.

### 2.3 Lanes and configuration

Snort and Suricata lanes: HOME_NET = 192.168.10.0/24, EXTERNAL_NET = !HOME_NET, every *_SERVERS = HOME_NET. HOME_NET comes
from the issue's network map, not from the traffic. 172.16.0.1 (the firewall's inside address, NATed attacker traffic)
is therefore external (evidence/rulesets/ruleset.txt, versions.md). MMT has no HOME_NET: run_one.sh passes it no
variables, and rules 292/293 test RFC 1918 addresses, so for MMT 172.16.0.1 counts as internal.

| Lane | What it is | Role |
|---|---|---|
| mmt, snort, suricata | Our rules with the HOME_NET above | **Headline** |
| et-suricata, et-snort3, community-snort3 | ET Open 7.0.17 on Suricata; ET Open 2.9.0 converted with snort2lua, with its 2,858 thresholds loaded as event_filter (filters.lua); Snort 3 community | **Headline baselines** |
| et-snort2 | The same ET Open 2.9.0 rules on Snort 2.9.20, stock Debian snort.conf | Supplementary baseline (closest to Asad's Snort 2.9.7) |
| snort-lab, suricata-lab | Our rules with HOME_NET = EXTERNAL_NET = any, as the writers tested them | Side check |
| et-suricata-extany | ET Suricata with EXTERNAL_NET = any | Side check: ET scan rules such as 2010937, 2018489 and 2010935 are written $EXTERNAL_NET -> $HOME_NET, so they cannot see a scan from inside |
| et-snort3-nofilters | The first et-snort3 replay, run before the event_filter thresholds were loaded (e.g. sid 2001581 fired 806 times instead of being rate-limited) | Conversion artifact, kept for the record; use et-snort3 |

## 3. Fairness: no CIC-IDS2017 data was used to build the rules

**No Thursday traffic, and no CIC-IDS2017 data at all (no pcap, flow CSV, label or flow statistic of any day), was used
to write, test or tune the rules.** No dev slice was used.

- **Writers.** Three Claude subagents, one per engine, ran mmt-rule-generator v1.12.0, snort-rule-generator v1.4.0 and
  suricata-rule-generator v1.4.0 unattended (the user chose Claude subagents over Devin for this run). Each was given the
  public CIC-IDS2017 description of the four Thursday attacks (victim DVWA on Apache/Ubuntu, Kali attacker, in-house
  Selenium framework), issue #90 or the task text, and an id range. Each writer's "Fairness statement" (rulegen/*.md)
  says that nothing under ~/datasets/ or the harness directory ~/experiments/cic-ids2017 on the replay host was opened,
  listed, globbed or replayed, and that no rule carries a dataset address, timestamp or victim port.
- **Labs.** Every rule was tested only on cyberlab captures against real DVWA, Metasploit Framework 6.5.13 and nmap
  7.95/7.99, plus emulators where a 2017 wire format was needed (MMT's Metasploit 4.15 emulator). cyberlab was pinned to
  montimage-projects/cyberlab **43630bd** (v1.5.0, contains 717646d per git merge-base --is-ancestor), recorded in all
  three writer reports.
- **Command-log audits.** Every command the writers ran on the replay host is logged with a timestamp:
  lab/mmt/commands.log (103 lines) and lab/snort/commands.log (169 lines) in this bundle, and
  lab/suricata/commands.log (441 lines, copied from lg-remote:~/experiments/cic-ids2017-rulegen/suricata/commands.log). A grep for
  datasets, the bare harness directory, cic-ids2017/, Thursday, GeneratedLabelled, CICIDS and MachineLearning finds
  only lines that name the bundle's own examples/2026-12-03-cic-ids2017/lab/... and rules directories (rsync copies of
  the writers' own work). In the Suricata log it also finds that writer's own audit greps (lines 396–405). No line reads
  ~/datasets or ~/experiments/cic-ids2017.
- **Two file-name exposures, disclosed by the writers.** The MMT writer ran one du -sh listing of the shared bundle
  directory, which printed the names and sizes of evidence/, evidence/labels, evidence/per_attack.csv and similar paths.
  The Suricata writer's final find, run after all 13 rules were written and tested, printed file names including
  evidence/labels/*_labels.csv. Both state that nothing there was opened, read or used (rulegen/mmt.md,
  rulegen/suricata.md). The MMT note does not say whether the listing came before or after its rules were final.
- **Precedent bundles.** The MMT and Suricata writers looked at examples/2026-12-02-attack-us26 (rules, lab scripts,
  rulegen notes, not its evidence/). MMT rules 285–287 start from that run's 275, 272 and 269. The Snort writer used it
  for syntax and lab templates only.
- **After the replay.** Nothing was changed: the replays hash every rule file (evidence/runs/<rs>/rules.sha256), and
  sections 5–6 were written after the scores were final.

## 4. Rules and engines

| Attack | MMT (ids 285–294) | Snort 3 (sids 1093001–1093043) | Suricata 7 (sids 1094001–1094042) |
|---|---|---|---|
| Web brute force | 285 | 1093001 GET, 1093002 POST, 1093003/1093004 failure pages | 1094001 GET, 1094002 POST, 1094003 failure pages |
| XSS | 286 | 1093010 URI, 1093011 body | 1094010 URI, 1094011 body |
| SQL injection | 287 | 1093020 URI, 1093021 MySQL error | 1094020 URI, 1094021 body, 1094022 error |
| Meterpreter stage / session / shell | 288 Windows stage, 289 Python stage, 290 TLV session, 291 cmd.exe shell | 1093040 x86, 1093041 x64, 1093042 Python, 1093043 osx | 1094030 x86, 1094031 x64 |
| Internal scan | 292 port scan, 293 reset sweep, 294 ARP sweep | 1093030 SYN w1024, 1093031 RST burst, 1093032 SYN fan-out, 1093033 T3, 1093034 ECN, 1093035 NSE UA | 1094040 SYN w1024, 1094041 RST burst, 1094042 T3 |

41 rules: mmt-rules/ (10), rules/ (18), rules-suricata/ (13). Engines (versions.md): MMT-Security 1.2.20 (a78a4fd) with
MMT-DPI 1.10.3, Snort 3.7.3.0, Suricata 7.0.17 (pinned digest), Snort 2.9.20. ET Open version 11347 (2026-12-02):
53,125 rules loaded on Suricata. On Snort 3, 53,005 enabled 2.9 rules went in; snort2lua commented out 44 and the load
test rejected 2 more, leaving 52,959. Community: 4,041 rules. All replays ran on lg-montimage (ssh alias lg-remote,
Ubuntu x86_64, 16 cores, 31 GB) and exited 0 with 9,322,025 packets; nothing was built or run on macOS.

## 5. Results

### 5.1 Phase 1: flow-level sensitivity (TPR) and specificity (TNR)

**Original CIC labels** (2,216 malicious, 456,752 benign), comparable with Asad et al.:

| Ruleset | alerts | strict TPR | strict TNR | pair TPR | pair TNR | pair-anytime TPR | pair-anytime TNR |
|---|---:|---:|---:|---:|---:|---:|---:|
| MMT (ours, 10 rules) | 1,013 | 0.0311 | 0.9998 | 0.7013 | 0.8473 | 1.0000 | 0.8436 |
| Snort 3 (ours, 18 rules) | 321,226 | 0.1191 | 0.8589 | 0.9779 | 0.8485 | 0.9838 | 0.8470 |
| Suricata 7 (ours, 13 rules) | 197,063 | 0.1083 | 0.8579 | 0.9779 | 0.8463 | 0.9838 | 0.8447 |
| ET Open, Suricata 7.0.17 (53,125 rules) | 26,454 | 0.0289 | 0.9971 | 0.3118 | 0.8618 | 1.0000 | 0.5421 |
| ET Open, Snort 3.7.3.0 via snort2lua (52,959 rules) | 29,909 | 0.0153 | 0.9901 | 0.0420 | 0.8490 | 1.0000 | 0.5291 |
| Snort 3 community (4,041 rules) | 169 | 0.0027 | 0.9999 | 0.0045 | 0.9968 | 0.0162 | 0.9949 |
| ET Open, Snort 2.9.20 (53,005 rules, supplementary) | 30,837 | 0.0293 | 0.9901 | 0.3109 | 0.8476 | 1.0000 | 0.5291 |

**CNS2022 corrected labels**, Attempted = benign (71,907 malicious, 290,169 benign):

| Ruleset | alerts | strict TPR | strict TNR | pair TPR | pair TNR | pair-anytime TPR | pair-anytime TNR |
|---|---:|---:|---:|---:|---:|---:|---:|
| MMT (ours, 10 rules) | 1,013 | 0.0016 | 0.9999 | 0.9986 | 0.9892 | 1.0000 | 0.9849 |
| Snort 3 (ours, 18 rules) | 321,226 | 0.9616 | 0.9940 | 0.9862 | 0.9870 | 0.9862 | 0.9861 |
| Suricata 7 (ours, 13 rules) | 197,063 | 0.9743 | 0.9936 | 0.9995 | 0.9863 | 0.9995 | 0.9853 |
| ET Open, Suricata 7.0.17 (53,125 rules) | 26,454 | 0.0021 | 0.9973 | 0.2266 | 0.8705 | 0.3505 | 0.3707 |
| ET Open, Snort 3.7.3.0 via snort2lua (52,959 rules) | 29,909 | 0.0024 | 0.9938 | 0.2544 | 0.8683 | 0.3505 | 0.3643 |
| Snort 3 community (4,041 rules) | 169 | 0.0001 | 0.9999 | 0.0134 | 0.9990 | 0.0137 | 0.9973 |
| ET Open, Snort 2.9.20 (53,005 rules, supplementary) | 30,837 | 0.0026 | 0.9938 | 0.2546 | 0.8661 | 0.3505 | 0.3643 |

**CNS2022 without the internal portscan** (140 malicious: web attacks and infiltration sessions):

| Ruleset | alerts | strict TPR | strict TNR | pair TPR | pair TNR | pair-anytime TPR | pair-anytime TNR |
|---|---:|---:|---:|---:|---:|---:|---:|
| MMT (ours, 10 rules) | 1,013 | 0.3214 | 0.9999 | 0.5714 | 0.9892 | 1.0000 | 0.9849 |
| Snort 3 (ours, 18 rules) | 321,226 | 0.7357 | 0.9940 | 0.7357 | 0.9870 | 0.7429 | 0.9861 |
| Suricata 7 (ours, 13 rules) | 197,063 | 0.7286 | 0.9936 | 0.7357 | 0.9863 | 0.7429 | 0.9853 |
| ET Open, Suricata 7.0.17 (53,125 rules) | 26,454 | 0.3000 | 0.9973 | 0.3286 | 0.8705 | 0.9714 | 0.3707 |
| ET Open, Snort 3.7.3.0 via snort2lua (52,959 rules) | 29,909 | 0.1857 | 0.9938 | 0.2071 | 0.8683 | 0.9714 | 0.3643 |
| Snort 3 community (4,041 rules) | 169 | 0.0357 | 0.9999 | 0.0571 | 0.9990 | 0.2286 | 0.9973 |
| ET Open, Snort 2.9.20 (53,005 rules, supplementary) | 30,837 | 0.3071 | 0.9938 | 0.3214 | 0.8661 | 0.9714 | 0.3643 |

**CNS2022 with Attempted counted as malicious** (sensitivity check):

| Ruleset | alerts | strict TPR | strict TNR | pair TPR | pair TNR |
|---|---:|---:|---:|---:|---:|
| MMT (ours, 10 rules) | 1,013 | 0.0015 | 0.9999 | 0.9881 | 0.9934 |
| Snort 3 (ours, 18 rules) | 321,226 | 0.9361 | 0.9941 | 0.9858 | 0.9936 |
| Suricata 7 (ours, 13 rules) | 197,063 | 0.9483 | 0.9937 | 0.9988 | 0.9930 |
| ET Open, Suricata 7.0.17 (53,125 rules) | 26,454 | 0.0021 | 0.9973 | 0.2296 | 0.8719 |
| ET Open, Snort 3.7.3.0 via snort2lua (52,959 rules) | 29,909 | 0.0023 | 0.9938 | 0.2481 | 0.8675 |
| Snort 3 community (4,041 rules) | 169 | 0.0001 | 0.9999 | 0.0132 | 0.9991 |
| ET Open, Snort 2.9.20 (53,005 rules, supplementary) | 30,837 | 0.0026 | 0.9938 | 0.2569 | 0.8675 |

**Asad et al. (IJIS 2024)**, Thursday, numbers as transcribed in issue #90:

| Engine / rules (Asad et al., Thursday, read from Fig. 3 and Fig. 10, as given in issue #90) | Sensitivity | Specificity |
|---|---|---|
| Snort 2.9.7.0 + Subscribed rules + IP blacklists, 2017 | ≈0.77 | ≈0.95–0.96 |
| Snort, 2018 | ≈0.73 (−5.93%) | +0.27% vs 2017 |
| Snort, 2019 | ≈0.72 (−0.64%) | unchanged |
| Snort, 2020 | ≈0.86 (+19.67%) | −1.65% vs 2019 |
| Suricata 6.0.8 + ET, 2017 | ≈0.860 | ≈0.9495 |
| Suricata, 2018 | ≈0.864 | ≈0.9494 |
| Suricata, 2019 | ≈0.866 | ≈0.9490 |
| Suricata, 2020 | ≈0.872 | ≈0.9485 |

How to read these tables:

- **The same attribution applies to every engine in a column.** Snort and Suricata alert per packet; MMT alerts once per
  incident or window (285 once per client/server pair and 300 s, 292 once per host pair and 5 s). Rules 291 and 292 print
  only one port each, so the harness takes every MMT alert's tuple from the pcap frame its event counter names
  (mmt_frames.py, section 2.2): all 1,013 alerts now carry a full tuple (scores.csv alerts_portless = 0). Strict still
  credits only the flow an alert fired on, and one MMT incident stands for many flows, so **strict under-counts MMT**,
  and pair is the fairer column for it.
- **The original labels call the internal portscan benign.** Snort's and Suricata's scan rules hit about 64k flows the
  original labels mark benign (section 5.3), which explains orig-strict TNR 0.8589 / 0.8579. Their CNS2022-strict FP
  count drops to 1,731 / 1,850. The CNS-oracle check of section 2.2 (TNR 0.8549 on the original labels) shows that
  this is what detecting the CNS2022 attacks costs on the original labels. Scan rules are penalised on the original labels
  and rewarded on CNS2022.
- **ET Open barely sees the scan.** Its noisiest scan rules in the extany lane (2010937, 2018489, 2010935) are
  written $EXTERNAL_NET -> $HOME_NET (checked in rs/et-suricata on lg-remote), and the scanner 192.168.10.8 is inside. With EXTERNAL_NET = any (section 5.5) CNS-pair TPR rises from 0.2266 to 0.9987, but strict stays at 0.0084.
- **pair-anytime is degenerate.** Any alert on 172.16.0.1 <-> 192.168.10.50 marks every web flow of the day, which is why
  ET reaches TPR 1.0000 on the original labels with TNR about 0.53.

### 5.2 Per-attack recall and false-positive flows

Each cell is **flows hit (recall)**. The benign row is the number of benign flows hit (FP flows). On CNS2022 that row
counts only the 288,172 rows labelled BENIGN; scores.csv FP also counts Attempted rows hit, so for example Snort CNS-strict
is 1,696 here and 1,731 there.

**Original labels, strict**

| Class (flows) | MMT | Snort 3 | Suricata 7 | ET Suri | ET Snort 3 | Comm. Snort 3 | ET Snort 2 |
|---|---:|---:|---:|---:|---:|---:|---:|
| web-bruteforce (1,507) | 13 (0.009) | 209 (0.139) | 185 (0.123) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |
| web-xss (652) | 33 (0.051) | 34 (0.052) | 34 (0.052) | 34 (0.052) | 1 (0.002) | 0 (0.000) | 34 (0.052) |
| web-sqli (21) | 17 (0.810) | 21 (1.000) | 21 (1.000) | 14 (0.667) | 17 (0.810) | 0 (0.000) | 17 (0.810) |
| infil-vista-metasploit (18) | 5 (0.278) | 0 (0.000) | 0 (0.000) | 15 (0.833) | 15 (0.833) | 5 (0.278) | 13 (0.722) |
| infil-dropbox-portscan (18) | 1 (0.056) | 0 (0.000) | 0 (0.000) | 1 (0.056) | 1 (0.056) | 1 (0.056) | 1 (0.056) |
| benign (456,752) | 111 | 64,432 | 64,922 | 1,312 | 4,504 | 24 | 4,508 |

**Original labels, pair**

| Class (flows) | MMT | Snort 3 | Suricata 7 | ET Suri | ET Snort 3 | Comm. Snort 3 | ET Snort 2 |
|---|---:|---:|---:|---:|---:|---:|---:|
| web-bruteforce (1,507) | 871 (0.578) | 1494 (0.991) | 1494 (0.991) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |
| web-xss (652) | 652 (1.000) | 652 (1.000) | 652 (1.000) | 652 (1.000) | 54 (0.083) | 0 (0.000) | 652 (1.000) |
| web-sqli (21) | 21 (1.000) | 21 (1.000) | 21 (1.000) | 21 (1.000) | 21 (1.000) | 0 (0.000) | 21 (1.000) |
| infil-vista-metasploit (18) | 9 (0.500) | 0 (0.000) | 0 (0.000) | 17 (0.944) | 17 (0.944) | 9 (0.500) | 15 (0.833) |
| infil-dropbox-portscan (18) | 1 (0.056) | 0 (0.000) | 0 (0.000) | 1 (0.056) | 1 (0.056) | 1 (0.056) | 1 (0.056) |
| benign (456,752) | 69,758 | 69,197 | 70,208 | 63,121 | 68,947 | 1,439 | 69,623 |

**CNS2022, strict**

| Class (flows) | MMT | Snort 3 | Suricata 7 | ET Suri | ET Snort 3 | Comm. Snort 3 | ET Snort 2 |
|---|---:|---:|---:|---:|---:|---:|---:|
| web-bruteforce (73) | 8 (0.110) | 72 (0.986) | 71 (0.973) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |
| web-bruteforce-attempted (1,292) | 0 (0.000) | 35 (0.027) | 24 (0.019) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |
| web-xss (18) | 18 (1.000) | 18 (1.000) | 18 (1.000) | 18 (1.000) | 0 (0.000) | 0 (0.000) | 18 (1.000) |
| web-xss-attempted (655) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |
| web-sqli (13) | 10 (0.769) | 13 (1.000) | 13 (1.000) | 9 (0.692) | 11 (0.846) | 0 (0.000) | 11 (0.846) |
| web-sqli-attempted (5) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |
| infil-vista-metasploit (15) | 4 (0.267) | 0 (0.000) | 0 (0.000) | 14 (0.933) | 14 (0.933) | 4 (0.267) | 13 (0.867) |
| infil-vista-metasploit-attempted (16) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |
| infil-other-attempted (3) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |
| infil-mac-cooldisk (4) | 4 (1.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |
| infil-mac-cooldisk-attempted (26) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |
| infil-dropbox-portscan (17) | 1 (0.059) | 0 (0.000) | 0 (0.000) | 1 (0.059) | 1 (0.059) | 1 (0.059) | 1 (0.059) |
| infil-portscan (71,767) | 68 (0.001) | 69045 (0.962) | 69960 (0.975) | 112 (0.002) | 147 (0.002) | 2 (0.000) | 147 (0.002) |
| benign (288,172) | 20 | 1,696 | 1,826 | 773 | 1,791 | 40 | 1,792 |

**CNS2022, pair**

| Class (flows) | MMT | Snort 3 | Suricata 7 | ET Suri | ET Snort 3 | Comm. Snort 3 | ET Snort 2 |
|---|---:|---:|---:|---:|---:|---:|---:|
| web-bruteforce (73) | 37 (0.507) | 72 (0.986) | 72 (0.986) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |
| web-bruteforce-attempted (1,292) | 542 (0.420) | 1282 (0.992) | 1282 (0.992) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |
| web-xss (18) | 18 (1.000) | 18 (1.000) | 18 (1.000) | 18 (1.000) | 1 (0.056) | 0 (0.000) | 18 (1.000) |
| web-xss-attempted (655) | 655 (1.000) | 655 (1.000) | 655 (1.000) | 655 (1.000) | 23 (0.035) | 0 (0.000) | 655 (1.000) |
| web-sqli (13) | 13 (1.000) | 13 (1.000) | 13 (1.000) | 13 (1.000) | 13 (1.000) | 0 (0.000) | 13 (1.000) |
| web-sqli-attempted (5) | 5 (1.000) | 5 (1.000) | 5 (1.000) | 5 (1.000) | 5 (1.000) | 0 (0.000) | 5 (1.000) |
| infil-vista-metasploit (15) | 7 (0.467) | 0 (0.000) | 0 (0.000) | 14 (0.933) | 14 (0.933) | 7 (0.467) | 13 (0.867) |
| infil-vista-metasploit-attempted (16) | 15 (0.938) | 0 (0.000) | 0 (0.000) | 16 (1.000) | 16 (1.000) | 15 (0.938) | 16 (1.000) |
| infil-other-attempted (3) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |
| infil-mac-cooldisk (4) | 4 (1.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |
| infil-mac-cooldisk-attempted (26) | 4 (0.154) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) | 0 (0.000) |
| infil-dropbox-portscan (17) | 1 (0.059) | 0 (0.000) | 0 (0.000) | 1 (0.059) | 1 (0.059) | 1 (0.059) | 1 (0.059) |
| infil-portscan (71,767) | 71727 (0.999) | 70812 (0.987) | 71767 (1.000) | 16247 (0.226) | 18262 (0.254) | 955 (0.013) | 18262 (0.254) |
| benign (288,172) | 1,908 | 1,834 | 2,029 | 36,911 | 38,175 | 265 | 38,188 |

(infil-step3-dropbox+portscan in per_attack.csv is the union of infil-dropbox-portscan and infil-portscan; it is not
listed again here.)

What fired (evidence/runs/<rs>/counts.tsv):

- **Brute force.** Snort 1093002 (POST body, 1,805 alerts) and 1093004 ("Login failed", 1,810), Suricata 1094002 (POST,
  1,625) and MMT 285 (8 alerts, one per 300 s window). The GET rules 1093001/1094001 and the Brute Force page failure
  rules 1093003/1094003 never fired, so the attack used login.php's POST form. Strict recall on the original labels is
  only 0.139 / 0.123: a detection_filter rule fires only after its threshold, and on later packets of the burst. Pair
  recall is 0.991. On CNS2022, 1,292 of the 1,365 brute-force flows are Attempted. Our Snort/Suricata hit 72 / 71 of the
  73 non-attempted flows strictly. No ET or community rule fired on the brute force under strict or pair attribution.
- **XSS.** Snort 1093010 (899 alerts), Suricata 1094010 (888), MMT 286 (904), ET 2009714 "Script tag in URI" (891 on
  Suricata). All of them hit the same 33–34 original-label XSS flows strictly and all 18 non-attempted CNS2022 XSS flows.
  None hits any of the 655 Attempted XSS flows strictly. The original labels' 652 XSS flows are mostly flows CNS2022
  calls Attempted.
- **SQL injection.** Our Snort and Suricata hit 21/21 (orig) and 13/13 (CNS) strictly, with the URI rules (10 alerts
  each) and the MySQL-error rules (3). MMT 287 hits 17 and 10; ET 14–17 and 9–11.
- **Vista infiltration (Metasploit).** Our Snort and Suricata hit 0 flows under every attribution: no stage rule
  (1093040–1093043, 1094030, 1094031) fired. MMT 288 did not fire either. MMT 291 (cmd.exe banner) fired 5 times; with its
  tuple taken from the pcap frame it hits 5 of 18 Vista flows strictly (4 of 15 on CNS2022) and 9 of 18 pair. ET catches 15 of 18 (orig) strictly with 2023207 "Windows DOS
  prompt command Error not recognized" (23,745 alerts on Suricata) and 2023205; the community ruleset with 46983
  "Microsoft cmd.exe banner" and 1292. Every signature that fires on these flows matches a plaintext cmd.exe shell on
  port 444. That suggests the session carried a plain command shell rather than a Meterpreter stage our rules
  recognise. This is read from which sids fired; the traffic was not decoded.
- **Mac infiltration ("Cool disk").** Only on CNS2022, which labels 4 flows (plus 26 Attempted) 192.168.10.25 ->
  205.174.165.73:444. **MMT hits all 4 strictly**, mostly with 290 (Meterpreter TLV session, 14 alerts, 4 flows) and also 289
  (Python Meterpreter stage, 1 alert, 1 flow). No other engine does. Snort and Suricata have no session rule. The Snort
  Python stage rule 1093042 matches only the current base64-zlib form, while MMT 289 also matches the 2017 plain-source
  form; that may be one factor, but it was not examined. The original labels call these flows benign, so the same alerts
  count as 4 of MMT's 111 original-label FP flows (290 hits 4 benign flows and 289 hits 1, which overlaps them).
- **Dropbox step.** The original labels' 18 "infil-dropbox-portscan" flows are Vista -> 205.174.165.73:444 sessions
  between 15:04 and 15:45 ADT, not the scan. Every ET and community lane hits 1 of them; MMT 291 hits 1 strictly, our Snort and Suricata 0. The Dropbox
  download itself is labelled benign in both sets. ET 2012647 "Dropbox.com Offsite File Backup in Use" hit 6–9 benign
  flows.
- **Internal portscan (CNS2022 only, 71,767 flows).** Snort 0.962 and Suricata 0.975 strict, MMT 0.001 strict (68 flows: its 62
  rule-292 alerts are one per host pair and 5 s, each credited to the one flow it fired on) and 0.999 pair. ET hits 0.002 strict and 0.226–0.254 pair. MMT 293 and 294 never fired.
  On CNS2022 the portscan starts at 14:00:31 ADT (cns_classes.csv), earlier than the 15:04 of the CIC schedule.

### 5.3 Noisiest SIDs (evidence/noisy_sids.csv)

Top three sids by benign flows hit, strict attribution:

| Ruleset | orig strict: top FP sids (benign flows hit) | CNS strict: top FP sids (benign flows hit) |
|---|---|---|
| mmt | 292 Internal port scan (T1046): one internal source probed 20 di (62); 286 Cross-site scripting (T1059.007): script markup (script tag, (24); 287 SQL injection (T1190): SQL syntax (UNION SELECT, quote+OR/AN (21) | 286 Cross-site scripting (T1059.007): script markup (script tag, (11); 287 SQL injection (T1190): SQL syntax (UNION SELECT, quote+OR/AN (9) |
| snort | 1093030 internal nmap SYN scan probes (window 1024, over 20 in 2 s) (63,396); 1093032 internal port scan: SYN fan-out from one host (over 100 in 5 (62,335); 1093031 internal port scan: burst of closed-port resets to one host  (32,456) | 1093030 internal nmap SYN scan probes (window 1024, over 20 in 2 s) (1,683); 1093031 internal port scan: burst of closed-port resets to one host  (1,669); 1093032 internal port scan: SYN fan-out from one host (over 100 in 5 (1,611) |
| suricata | 1094040 Infiltration - nmap raw SYN scan probe (window 1024, MSS-onl (64,625); 1094041 Infiltration - port scan, burst of RST/ACK from closed ports (33,425); 1094042 Infiltration - nmap OS detection probe T3 (SYN+FIN+PSH+URG) (178) | 1094041 Infiltration - port scan, burst of RST/ACK from closed ports (1,798); 1094040 Infiltration - nmap raw SYN scan probe (window 1024, MSS-onl (1,756); 1094002 Web Attack Brute Force - repeated web login password guesses (24) |
| et-suricata | 2024364 ET SCAN Possible Nmap User-Agent Observed (292); 2067085 ET INFO NTLM Session Setup Request - Negotiate (159); 2067086 ET INFO NTLMv1 Session Setup Response - Challenge (159) | 2027757 ET DNS Query for .to TLD (158); 2032987 ET INFO HTTP Request to a *.tw domain (143); 2027758 ET DNS Query for .cc TLD (87) |
| et-snort3 | 2072752 ET POLICY OpenSSH Vulnerable Version Banner Observed (CVE-20 (3,317); 2024364 ET SCAN Possible Nmap User-Agent Observed (292); 2067085 ET INFO NTLM Session Setup Request - Negotiate (159) | 2072752 ET POLICY OpenSSH Vulnerable Version Banner Observed (CVE-20 (1,076); 2027757 ET DNS Query for .to TLD (158); 2032987 ET INFO HTTP Request to a *.tw domain (143) |
| community-snort3 | 1394 INDICATOR-SHELLCODE x86 inc ecx NOOP (11); 648 INDICATOR-SHELLCODE x86 NOOP (5); 1675 SERVER-ORACLE misparsed login response (4) | 402 PROTOCOL-ICMP destination unreachable port unreachable packe (12); 1394 INDICATOR-SHELLCODE x86 inc ecx NOOP (8); 382 PROTOCOL-ICMP PING Windows (8) |
| et-snort2 | 2072752 ET POLICY OpenSSH Vulnerable Version Banner Observed (CVE-20 (3,317); 2024364 ET SCAN Possible Nmap User-Agent Observed (292); 2067085 ET INFO NTLM Session Setup Request - Negotiate (159) | 2072752 ET POLICY OpenSSH Vulnerable Version Banner Observed (CVE-20 (1,076); 2027757 ET DNS Query for .to TLD (158); 2032987 ET INFO HTTP Request to a *.tw domain (143) |

FP flows per lane (scores.csv):

| Ruleset | orig strict FP | orig pair FP | CNS strict FP | CNS pair FP |
|---|---:|---:|---:|---:|
| mmt | 111 | 69,758 | 20 | 3,129 |
| snort | 64,432 | 69,197 | 1,731 | 3,776 |
| suricata | 64,922 | 70,208 | 1,850 | 3,971 |
| et-suricata | 1,312 | 63,121 | 773 | 37,587 |
| et-snort3 | 4,504 | 68,947 | 1,791 | 38,219 |
| community-snort3 | 24 | 1,439 | 40 | 280 |
| et-snort2 | 4,508 | 69,623 | 1,792 | 38,864 |
| snort-lab | 85,561 | 102,367 | 14,490 | 22,190 |
| suricata-lab | 64,945 | 70,236 | 1,878 | 4,055 |
| et-suricata-extany | 2,334 | 115,450 | 927 | 39,539 |
| et-snort3-nofilters | 5,610 | 125,205 | 1,955 | 44,926 |

On the original labels nearly all of our Snort/Suricata false positives are the scan rules on the Vista's scan flows,
which the original labels call benign. On CNS2022-strict our Snort's scan rules still hit 1,611–1,683 benign flows,
whose cause was not examined. MMT's 20 CNS-strict FPs are 286 (11) and 287 (9) on web requests CNS2022 labels benign; its orig-strict FPs rose
from 49 to 111 once alerts were matched to their frames, mostly rule 292 (62 flows) on the scan the original labels call benign.
ET's largest FP sources are information and policy rules: NTLM session setup (2067085–2067087, 14,159 flows each under
pair), DNS queries for .to/.biz/.cc TLDs (2027757, 2027863, 2027758), and on Snort the OpenSSH vulnerable-banner policy
rule 2072752 (3,317 orig-strict benign flows).

### 5.4 Against Asad et al.

- **Sensitivity cannot be reproduced.** Brute force is 1,507 of the 2,216 original malicious flows (68%). No ET Open
  2026 rule fires on it under strict or pair attribution, so ET's orig sensitivity is at most 0.3118 (pair) unless every
  web flow of the day is credited (pair-anytime, TPR 1.0000 at TNR 0.5421). Asad's Suricata sensitivity ≈0.86 falls between
  those two readings, but his specificity ≈0.95 lies between our strict (0.9971) and pair (0.8618) readings, so no single
  attribution matches both of his numbers. His mapping is not stated (labels/asad_method_notes.txt), and his rule sets differed: 2017–2020
  snapshots, Snort Subscribed rules, and IP blacklists, which the paper says flagged many flows. None of those were re-run.
- **Our rules against his numbers.** On the original labels with pair attribution, our Snort 3 and Suricata reach 0.9779
  sensitivity at 0.85 specificity, above his 0.86–0.87 sensitivity and 0.10 below his specificity. The specificity gap is
  the portscan labelled benign (section 5.1). On the corrected labels our Snort 3 and Suricata rules reach about 0.986 or higher in both
  sensitivity and specificity under pair attribution, and above 0.96 in both under strict.
- **Year-on-year ET drift** is not measured here: one 2026 ET Open snapshot was run.

### 5.5 Side lanes (scripts/README.md)

| Lane | alerts | orig strict TPR / TNR | orig pair TPR / TNR | CNS strict TPR / TNR | CNS pair TPR / TNR | compare with |
|---|---:|---|---|---|---|---|
| snort-lab | 336,931 | 0.1191 / 0.8127 | 0.9779 / 0.7759 | 0.9751 / 0.9501 | 0.9995 / 0.9235 | snort |
| suricata-lab | 197,143 | 0.1042 / 0.8578 | 0.9779 / 0.8462 | 0.9745 / 0.9935 | 0.9995 / 0.9860 | suricata |
| et-suricata-extany | 27,769 | 0.0289 / 0.9949 | 0.3118 / 0.7472 | 0.0084 / 0.9968 | 0.9987 / 0.8637 | et-suricata |
| et-snort3-nofilters | 31,466 | 0.0153 / 0.9877 | 0.0420 / 0.7259 | 0.0092 / 0.9933 | 0.9985 / 0.8452 | et-snort3 |

- **snort-lab** loads our Snort rules with HOME_NET = any, as the writer tested them. Rule 1093032 (SYN fan-out from one
  host) then also fires on external sources: 14,367 benign CNS-strict flows against 1,611 in the HOME_NET lane
  (counts.tsv), and CNS-strict TNR falls from 0.9940 to 0.9501. suricata-lab is almost identical to suricata.
- **et-suricata-extany** shows what ET's scan rules see with EXTERNAL_NET = any: CNS-pair TPR 0.9987, but orig-pair TNR
  0.7472, with 2010937 (inbound to MySQL port), 2018489 (NMAP OS detection probe) and 2010935 as the noisiest sids.
- **et-snort3-nofilters** is the conversion artifact: without the event_filter thresholds snort2lua moved out of the
  rules, rate-limited rules fire on every packet.
- **Snort 3 ET XSS gap.** ET 2009714 is present in the converted rs/et-snort3 rules (checked on lg-remote) and fires 891
  times on Snort 2.9.20 and on Suricata, but 0 times on Snort 3, hence ET Snort 3's XSS recall 0.002 (orig strict). The
  Snort writer saw the same 0 on its lab XSS trace (rulegen/snort.md). The cause was not investigated.

## 6. Rules that never fired on Thursday

From counts.tsv: Snort 1093001, 1093003, 1093040, 1093041, 1093042, 1093043; Suricata 1094001, 1094003, 1094021, 1094030,
1094031; MMT 288, 293, 294. That is 14 of 41 rules. The GET brute-force and Brute Force page rules had no matching
traffic (the attack used login.php POST). Suricata 1094021 covers POST SQL injection and the attack used GET. Every
Windows Meterpreter stage rule stayed silent (section 5.2).

## 7. Limits

- **Label errors.** The original labels call the Vista internal portscan and the Mac session benign and mark 652 XSS
  flows malicious where CNS2022 finds 18 with an attack. CNS2022 is newer and preferred, but it is also an automated
  relabelling: its Attempted class and its portscan window (from 14:00:31 ADT) are taken as given.
- **NAT.** All web attack traffic appears as 172.16.0.1 -> 192.168.10.50. Rules keyed per source (brute-force thresholds)
  see one NATed source. Pair attribution groups every web flow of the day on one host pair.
- **Time zone.** Original timestamps are ADT (UTC−3) truncated to the minute, so their windows are 60 s wide and 1,661
  benign rows share a 5-tuple and window with malicious rows (oracle TNR ceiling 0.9964).
- **Incident vs packet alerts.** MMT reports incidents, and some MMT alerts print no ports (the harness rebuilds the
  tuple from the pcap frame, section 2.2). Strict attribution still under-counts MMT, and pair attribution credits neighbours. No single attribution is fair to all engines, so all three are shown.
- **Asad's numbers are not reproduced** by any attribution here (section 5.4). His alert-to-flow mapping, HOME_NET and
  rule snapshots are unknown or were not available.
- **Baselines.** ET Open on Snort 3 is a snort2lua conversion: 46 rules lost, thresholds moved to event_filter, and the
  XSS rule 2009714 silent (section 5.5). Snort Subscribed/registered rules (Asad's Snort set) and IP blacklists were not
  run. Only the community ruleset was, as the acceptance criterion asks.
- **Meterpreter labs.** The Snort and Suricata writers tested the stage transfer only, with Metasploit 6.5.13. The 2017
  Metasploit (4.x) behaviour was emulated (MMT) or checked against source, not run. On Thursday no stage rule fired.
- **Dropbox and Cool disk.** The Dropbox download looks like ordinary HTTPS to Dropbox and no rule targets it. For Cool
  disk, the issue's assumption that it has no network signal does not hold: its Metasploit session to the attacker is
  detectable, and MMT 289/290 caught it (section 5.2). The infection vector itself (the file on the Mac) has no network
  signal.
- **Brute-force pace unknown.** Thresholds (MMT 10 in 300 s, Snort 10 in 60 s, Suricata 10 in 120 s) were set on lab
  guessers without knowing the dataset's pace.
- **One host, one snapshot.** One ET Open snapshot (11347) and one replay per lane; no year-on-year series.

## 8. Reproduction

Every replay, build and scoring step runs on the Linux replay host, never on macOS (evidence/scripts/README.md, env.sh
holds the paths).

```bash
# dataset (read-only), downloaded through the official CIC form; checksums in evidence/versions.md
#   ~/datasets/cic-ids2017/pcap/Thursday-WorkingHours.pcap, ~/datasets/cic-ids2017/GeneratedLabelledFlows.zip
#   ~/datasets/cic-ids2017-cns2022/CICIDS2017_improved.zip
# Mac -> replay host: skills/ and the harness only
rsync -a --delete --exclude __pycache__ --exclude .snort-cic.sh skills/ lg-remote:experiments/cic-ids2017/repo/skills/
rsync -a --delete examples/2026-12-03-cic-ids2017/evidence/scripts/ \
  lg-remote:experiments/cic-ids2017/repo/examples/2026-12-03-cic-ids2017/evidence/scripts/

ssh lg-remote
cd ~/experiments/cic-ids2017 && . repo/examples/2026-12-03-cic-ids2017/evidence/scripts/env.sh
S=$CIC_BUNDLE/evidence/scripts
python3 -I $S/labels.py build                      # labels/{orig,cns}.tsv.gz, evidence/labels/*.csv
tcpdump -tt -nn -r $CIC_PCAP 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' \
  | awk '{split($3,s,"."); d=$5; sub(/:$/,"",d); split(d,t,"."); print $1, s[1]"."s[2]"."s[3]"."s[4], s[5], t[1]"."t[2]"."t[3]"."t[4], t[5]}' > labels/syn.txt
python3 -I $S/labels.py offsets labels/syn.txt     # evidence/labels/offsets.csv
python3 -I $S/validate_scorer.py                   # must print VALIDATION PASS
bash $S/et_prep.sh                                 # ET Open + community rulesets, evidence/rulesets/
tmux new -d -s cicbase "bash $S/run_all.sh et-suricata et-snort3 community-snort3 et-snort2"
bash $S/run_one.sh et-suricata-extany              # EXTERNAL_NET=any side lane
# the original first et-snort3 run (before filters.lua existed) was kept by renaming it by hand:
#   mv out/et-snort3 out/et-snort3-nofilters   (and the same under evidence/runs/), then
bash $S/run_one.sh et-snort3                       # again, with filters.lua
PAR=5 bash $S/score_all.sh && bash $S/collect.sh && bash $S/versions.sh

# back on the Mac: pull the evidence (never push evidence/ outputs)
rsync -a --exclude scripts lg-remote:experiments/cic-ids2017/repo/examples/2026-12-03-cic-ids2017/evidence/ \
  examples/2026-12-03-cic-ids2017/evidence/
```

Our rules, once rulegen/ holds the three writer reports, with one command from the Mac checkout. It pushes skills/, the
harness and the rule dirs, runs run_ours.sh on lg-remote (build_mmt, lanes snort, snort-lab, suricata, suricata-lab and
mmt, then score_all, collect and versions) and pulls evidence/ back:

```bash
bash examples/2026-12-03-cic-ids2017/evidence/scripts/mac_run_ours.sh
```

The writers' lab runs are in lab/{mmt,snort,suricata}/ with their own runners (run_tests.sh, test_rules.sh) and outputs.

**Not committed.** No dataset pcap, label CSV or derived per-flow table is in the bundle: the pcap, the CSVs, the
normalised label tables, alerts.tsv.gz, tuples and raw alert logs stay on lg-remote under ~/experiments/cic-ids2017/.
evidence/labels/*.csv are per-class and per-hour counts, and runs/<rs>/sample.tsv holds 50 alert lines per run. The
lab Meterpreter stage pcaps carry real Metasploit stage binaries (and three benign look-alike traces real Windows executables), so
they are kept on lg-remote only:

| Trace (lg-remote) | sha256 |
|---|---|
| snort/repo/labs/1093040.meterpreter_stage/out/attack.pcap (x86) | 0bdf46eb73b92a2639d2310ef23cb9b9f5b941a6e6f750e4287a972b0d643949 |
| snort/.../attack-x64.pcap | ed9a5dec65ec30387fb85399ebd6d5d9b8e9b8887486e6846d1797181e7490e7 |
| snort/.../attack-python.pcap | d28c3f19029c47f1b06617f40e510c90a322fb2e846bfb8ec28faa7f55fc44c5 |
| snort/.../attack-osx.pcap | 1f76a36e5272c2c08108d027d3480d513376770ca53d45286e400a8e853494fa |
| suricata/repo/labs/msf-meterpreter/out/attack.pcap | c557f9ba2e35d00042a47c9f20abd2e06e771df0c968437bdaba2fe215161536 |
| suricata/repo/labs/msf-meterpreter/out/attack-x64.pcap | d4a3b60a6aae35ef62bda910f3268d03a32b5df3f5db1e7d0b3155d7dd60bc22 |
| snort/repo/labs/1093040.meterpreter_stage/out/benign.pcap (benign look-alike, Windows executables) | c7442147865c1e89218b43693571552c98ef487821b18c0f379015c6c1d8f180 |
| suricata/repo/labs/msf-meterpreter/out/benign.pcap (benign look-alike, Windows executable) | 79733e103417489fdd14c1df2fd6acc9af667462ea118c4fe5acb0e29d6dd98b |
| mmt/pcap/288.meterpreter_session.attack.pcap | a34bc8668df24aeaab6c67f0f65df269ae73560f050b85c05df19c0880b1fdce |
| mmt/pcap/288.meterpreter_session.attack-msf4.pcap | e13c2eb148a99d539c1432e2bcf9e71608cdaab5b23ac88f652d45b012fcd16e |
| mmt/pcap/288.meterpreter_session.benign.pcap | 8863fb4bc960ba3020d6272fdb1ee46d486b649e4e1936d44a7ffd41876d63fb |

(paths under ~/experiments/cic-ids2017-rulegen/; from lab/snort/traces/REMOTE-ONLY.txt, lab/suricata/labs/SHA256SUMS and
lab/mmt/pcap/REMOTE-ONLY.txt)

## 9. Acceptance criteria (issue #90)

| Criterion | Status |
|---|---|
| Bundle with report.md, rules (MMT XML, Snort, Suricata), evidence (aggregates, scoring CSVs, scripts), reproduction; no pcaps committed | Done. Lab pcaps under 1 MB from the writers' own labs only; no dataset pcap or CSV (section 8) |
| Phase 1 table: flow-level sensitivity and specificity per engine, original and CNS2022 labels, next to Asad's numbers | Done (section 5.1) |
| ET Open and Snort community re-run on Thursday with the same scorer | Done: ET Open on Suricata 7, Snort 3 and Snort 2.9.20; Snort 3 community. Registered rules not run (section 7) |
| Per-attack recall and FP flows per engine, noisiest SIDs named | Done (sections 5.2, 5.3) |
| No Thursday traffic used to build the rules (stated) | Done (section 3), with the two file-name exposures disclosed |
| Limits: label errors, NAT, time-zone offset, incident vs packet alerts | Done (section 7) |
| examples/README.md lists the run | Done |

## 10. Bundle

| Path | Contents |
|---|---|
| mmt-rules/, rules/, rules-suricata/ | The 41 generated rules |
| rulegen/{mmt,snort,suricata}.md | Writer notes: fairness statement, sources, signals, thresholds, lab results, unattended questions |
| lab/{mmt,snort,suricata}/ | cyberlab missions, runners, lab pcaps (writers' own, each under 1 MB), test outputs, command logs (all three) |
| evidence/scores.csv, per_attack.csv, noisy_sids.csv | Flow-level scores, per-class recall, noisiest sids, all lanes |
| evidence/runs/<rs>/ | counts.tsv (per-sid counts and hits), scores, per_attack, noisy, status, rules.sha256, engine logs, 50-line sample |
| evidence/labels/ | Label validation, class and hour counts, offsets, scorer validation, Asad method notes |
| evidence/rulesets/ | Baseline ruleset ids, hashes, lint/load logs, disabled rules |
| evidence/versions.md | Engines, dataset checksums, replays |
| evidence/scripts/ | The harness (README.md lists every script) |

## Citation

- Dataset: I. Sharafaldin, A. Habibi Lashkari, A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and
  Intrusion Traffic Characterization", ICISSP 2018. https://www.unb.ca/cic/datasets/ids-2017.html
- Corrected labels: L. Liu, G. Engelen, T. Lynar, D. Essam, W. Joosen, "Error Prevalence in NIDS datasets: A Case Study
  on CIC-IDS-2017 and CSE-CIC-IDS-2018", IEEE CNS 2022, pp. 254–262. https://intrusion-detection.distrinet-research.be/CNS2022/
- Baseline: H. Asad, S. Adhikari, I. Gashi, "A perspective–retrospective analysis of diversity in signature-based
  open-source network intrusion detection systems", International Journal of Information Security 23(2):1331–1346,
  2024, doi:10.1007/s10207-023-00794-9.
