# CIC-IDS2017 Thursday web attacks and infiltration (issue #90) - Snort 3 rules

Engine: Snort 3.7.3.0 (image snort-rule-generator/snort:3.7.3.0, id d3fd490660a5), run only on lg-remote through
skills/snort-rule-generator/scripts/snort.sh. Skill: snort-rule-generator v1.4.0 (copy under skills/ on branch
feat/90-benchmark-cic-ids2017-vs-the-snort, rsynced to lg-remote), **unattended** mode (no push, no PR, no issue).
Run mode: writer: Claude subagent (issue-resolver Step 3); blind writer, no question asked, documented defaults taken.
Cyberlab: `git -C $CYBERLAB_DIR log -1 --oneline` -> `43630bd feat(cyberlab): add Saddam SSDP reflection lab (#36) (#49)` (contains
717646d, checked with git merge-base --is-ancestor; cyberlab v1.5.0); `cyberlab_deps.sh probe` -> `local checkout:
~/workspace/montimage-projects/cyberlab/skills/cyberlab/scripts` (CYBERLAB_DIR=~/workspace/montimage-projects/cyberlab,
after `git pull --ff-only`: already up to date).
Other tools in the labs: DVWA vulnerables/web-dvwa sha256:dae203fe1164 (2018-10-12); Selenium 4.54.0 + Debian Chromium 156.0.8078.114
headless; nmap 7.99 (Alpine); Metasploit Framework 6.5.13 (metasploitframework/metasploit-framework sha256:c8fdedcdbfa6, built 2026-11-26).
Work dir: lg-remote:~/experiments/cic-ids2017-rulegen/snort/ (paths.env, scratch rules repo repo/ with rules/ tests/ labs/, source
intel intel/, evidence evidence/<sid>-iter-<n>/, cross-fire crossfire/, ET comparison compare/, audit log commands.log).

Result: **18 rules, all PASS** on the skill's own checks (prelint, shape, lint, cyberlab provenance and verify, runtime, attack fires,
benign silent) on real lab captures; 13 registered as regression tests, regression 0 failing of 13. Every attack of the task got rules:
brute force 4, XSS 2, SQL injection 2, infiltration 10 (6 for the internal scan stage, 4 for the Meterpreter stage). Each rule is at
most PARTIAL as a claim about the dataset: none of the traces is the dataset's traffic, and detection on it is UNTESTED.

## Fairness statement

Given (and nothing else about the dataset): the task text of this run - the public CIC-IDS2017 description of the four attacks
(Web Attack - Brute Force against DVWA's login/brute-force form for about 40 minutes; Web Attack - XSS via Selenium; Web Attack - SQL
Injection against DVWA's SQLi page, about 2 minutes; Infiltration: a Windows Vista victim compromised with Metasploit through a
downloaded malicious file and a Meterpreter reverse shell, a Mac victim infected by a malicious file ("Cool disk"), a Dropbox download
on the Vista host, then a portscan and nmap scans from the Vista host against all internal clients), the victim description (DVWA on
Apache/Ubuntu, Kali attacker, in-house Selenium framework), the sid range and the output paths.

Not opened, listed, globbed, read, downloaded or replayed: anything under lg-remote ~/datasets/ (in particular ~/datasets/cic-ids2017*),
the harness dir ~/experiments/cic-ids2017, any CIC-IDS2017 pcap, CSV, label file or flow statistic, issue #90 itself, and the Asad et al.
(IJIS 2024) result tables. No listing of ~/experiments/ or ~/datasets/ was run. The rules carry no dataset address, timestamp or victim
port: they use any/$HOME_NET, the http service and tool defaults only. Not opened either: the parallel writers' outputs in this bundle
(mmt-rules/, rules-suricata/) and the earlier benchmark's dataset evidence (examples/2026-12-02-attack-us26/evidence/, its report.md).

Looked at in this run (all fetched on lg-remote, 2026-12-03, saved in the work dir intel/):
- MITRE ATT&CK through fetch_intel.py: T1110, T1110.001, T1190, T1059.007, T1046, T1018, T1204.002, T1105, T1571, T1203;
  CAPEC through fetch_intel.py: CAPEC-49, 63, 66, 112, 292, 300, 591, 592 and the T-id -> CAPEC mapping for T1110.001, T1190, T1059.007,
  T1046, T1204.002.
- Tool sources: digininja/DVWA (login.php; vulnerabilities/brute low.php and index.php; sqli and sqli_blind low.php; xss_r and xss_s
  low.php; xss_d index.php); rapid7/metasploit-framework (lib/msf/core/payload/stager.rb, handler/reverse_tcp.rb,
  payload/windows/meterpreter_loader.rb, payload/windows/x64/meterpreter_loader_x64.rb, payload/windows/reverse_tcp.rb,
  payload/python/reverse_tcp.rb, payload/python/meterpreter_loader.rb, modules/payloads/stages/python/meterpreter.rb,
  modules/payloads/stages/osx/x64/meterpreter.rb); nmap/nmap (osscan2.cc, tcpip.cc, scan_engine_raw.cc, nselib/http.lua).
- Specs and manuals: RFC 9293; nmap reference guide (port scanning techniques) and nmap book (OS detection methods).
- Existing rules: ET Open emerging-all.rules (rules.emergingthreats.net/open/snort-2.9.0, grep and a replay of 9 selected rules).
- On lg-remote, outside the dataset: listings of ~/experiments/attack-us26-rulegen/snort/ (the earlier writer's work dir, names only)
  and ~/workspace/montimage-projects/, `docker images`, and `ps` (it showed another agent's cyberlab run, left untouched).
- Metasploit history (public source): git ls-remote --tags, and meterpreter_loader.rb, python/reverse_tcp.rb, python/meterpreter_loader.rb
  at tags 4.14.25 and 4.15.0 (mid-2017), to check the stage formats of the dataset's era.
- Lab templates of this repo: the lab definitions of examples/2026-12-02-attack-us26/lab/snort/labs/ (DVWA/Selenium and nmap labs) and
  the style of examples/2026-12-02-attack-us26/rulegen/snort.md and its rules (rule syntax only). No trace of that run was reused: all
  traces were captured in this run under cyberlab 43630bd.

## Setup and deviations from the skill

- Rules repo: a scratch repo lg-remote:~/experiments/cic-ids2017-rulegen/snort/repo (git init, .snort-rule-generator marker), because
  the skill's Steps 0/5/7 write into `$R` and other agents use the shared copies. Repo sync skipped (local-only repo, no origin).
  Regression baseline: 0 failing of 0. Finished files were copied into this bundle; nothing was committed.
- Labs were written by hand from the cyberlab lab contract (`cyberlab new` not used); each passed `cyberlab check` (RESULT PASS
  isolation policy), every trace `cyberlab run` + `verify` (RESULT PASS, 0 packets dropped) and `cyberlab doc` (no WARN). One lab per
  attack (five missions) instead of one per rule; rules of an attack share their lab.
- Meterpreter lab and cyberlab safety rule 2 (no working reverse shell): the real Metasploit multi/handler serves each staged payload,
  and a stager emulator connects and reads the stage exactly as a reverse_tcp stager does, hashes it and drops it. Nothing is executed
  and no session follows, so the Meterpreter session traffic after the stage (TLV packets) was not produced. In this lab the cyberlab
  `victim` service is the attacker's handler and the `generator` is the compromised host: the trace documents' "Attacker/Victim" labels
  are cyberlab's service roles, mechanism.md gives the real roles. The four Meterpreter attack pcaps stay on lg-remote (they carry
  Meterpreter binaries); hashes in lab/snort/traces/REMOTE-ONLY.txt.
- Lab fixes during the run (each followed by a full rerun of the lab's traces): XSS - accept every stored-XSS alert on page load;
  Meterpreter - one handler resource file per mode (the combined file never opened 4446), LHOST taken from the handler's own address,
  and `sleep` at the end of the resource file (msfconsole without a TTY exits when the file ends); expect.json fixes (offloaded large
  segments, the ECN probe's reserved bit, a longer benign base64 job).
- Step 7: register_test.sh registered 13 rules as 13 tests. Not registered: 1093002, 1093004 (they fire on attack-login.pcap, not the
  lab's attack.pcap that register_test.sh requires), 1093041-1093043 (attack-x64/-python/-osx.pcap). test_rule.sh passed for all 18.
- Per-attack work files (brief.md, research.md, attack-signal.md, questions.md, report.md) were not written separately: their content
  is this file (fairness and sources = research; "How the attack works" = attack-signal; "Unattended questions" = questions.md).
  `check_attack_signal.py --report` was run on this file with every rule file (result below).

## Engine and lab findings (Snort 3.7.3.0 stock snort.lua)

1. Metasploit's handler writes the 4-byte stage length and the stage in two sends: the length travels alone in the first segment and
   the stage (windows x86/x64) starts a segment with "MZ". The stage rules anchor at depth 17/26 so they match both at the head of a
   segment and after the length if both arrive together. The osx x64 stage has no length: the mid-stager is sent first.
2. ET Open's Meterpreter stage rules (sids 2009581, 2010454, commented out in ET Open) never fired on the Metasploit 6.5.13 stages:
   they look for the old "metsrv.dll" string layout. The MZ bootstrap Metasploit patches into the DOS header is still there.
3. nmap 7.99's OS-detection ECN probe sets a reserved TCP bit besides SYN+ECE+CWR (window 3, urgent pointer 0xF7F5); Snort's
   `flags:SCE` ignores the reserved bits, so the rule matches.
4. A UNION-SELECT pattern without a column list fired on the benign name "union select menu" (iteration 1 of 1093020); requiring a
   column list (comma, FROM, NULL, a number, @@ or 0x) after SELECT removed it and kept all 13 injection requests.
5. http_client_body is percent-decoded with plus signs kept; file_data holds gzip-decoded DVWA pages (as in the US26 run).

## Rules

| sid | file | attack | logic |
|---|---|---|---|
| 1093001 | rules/1093001.web_login_brute_force_get.rules | Brute Force | >10 URIs with password= and a user field from one source in 60 s |
| 1093002 | rules/1093002.web_login_brute_force_post.rules | Brute Force | >10 POST bodies with password= and a user field from one source in 60 s |
| 1093003 | rules/1093003.web_login_failure_storm_password_incorrect.rules | Brute Force | >5 "password incorrect" replies to one client in 60 s |
| 1093004 | rules/1093004.web_login_failure_storm_login_failed.rules | Brute Force | >5 "Login failed" pages to one client in 60 s |
| 1093010 | rules/1093010.xss_in_http_uri.rules | XSS | script tag (also %3cscript), on-event handler, svg/iframe, javascript:, document.cookie in http_uri |
| 1093011 | rules/1093011.xss_in_http_body.rules | XSS | the same, raw or encoded, in http_client_body |
| 1093020 | rules/1093020.sqli_in_http_uri.rules | SQL Injection | SQL syntax after a quote, UNION SELECT with a column list, subquery, injection functions in http_uri |
| 1093021 | rules/1093021.mysql_syntax_error_in_response.rules | SQL Injection | "You have an error in your SQL syntax" in a reply body |
| 1093030 | rules/1093030.nmap_syn_probe_window_1024.rules | Infiltration (scan) | >20 SYN with window 1024 from one internal source in 2 s |
| 1093031 | rules/1093031.closed_port_reset_storm.rules | Infiltration (scan) | >30 RST/ACK with seq 0 to one internal host in 3 s |
| 1093032 | rules/1093032.internal_syn_fanout.rules | Infiltration (scan) | >100 SYN from one internal source to internal hosts in 5 s (connect scans) |
| 1093033 | rules/1093033.nmap_os_probe_t3.rules | Infiltration (scan) | nmap OS probe T3: SYN+FIN+PSH+URG, window 256 |
| 1093034 | rules/1093034.nmap_os_probe_ecn.rules | Infiltration (scan) | nmap OS ECN probe: SYN+ECE+CWR, window 3 |
| 1093035 | rules/1093035.nmap_nse_http_user_agent.rules | Infiltration (scan) | User-Agent "Nmap Scripting Engine" |
| 1093040 | rules/1093040.meterpreter_x86_stage_transfer.rules | Infiltration (Meterpreter) | server pushes "MZ" + x86 reflective bootstrap |
| 1093041 | rules/1093041.meterpreter_x64_stage_transfer.rules | Infiltration (Meterpreter) | server pushes "MZ" + x64 reflective bootstrap |
| 1093042 | rules/1093042.meterpreter_python_stage_transfer.rules | Infiltration (Mac/Python Meterpreter) | server pushes base64 of a best-compression zlib blob ("eNr" + 1000 base64 chars) |
| 1093043 | rules/1093043.meterpreter_osx_x64_midstager.rules | Infiltration (Mac) | server pushes the osx x64 mid-stager (macOS mmap syscall stub) |

All 18 lint clean alone and together (lab/snort/test-results/cic-ids2017.rules: text rules 237 = baseline 219 + 18). NOTE lint-perf
"no fast pattern" for 1093010, 1093011, 1093020 (pcre-only) and 1093030-1093034 (header-only).

## Per attack

### Web Attack - Brute Force - sids 1093001, 1093002, 1093003, 1093004
- Lab labs/1093001.dvwa_brute_force: victim DVWA; generator Selenium + headless Chromium, filling the form and clicking Login.
  attack.pcap: 81 GETs on the DVWA Brute Force page in 136 s (peak 36 a minute), 80 failures then success; attack-login.pcap: 41 POSTs
  to login.php with the CSRF token in 70 s (peak 36 a minute); benign.pcap: three people log in from one address at typing pace with
  typos (brute page 2 typos, login.php 1 and 3 typos): 4 GET logins, 7 login POSTs (peak 7 a minute), at most 4 failures a minute.
- Results: 1093001 attack 71 / benign 0 (and 0 on the SQLi benign trace); 1093002 attack-login 32 / benign 0; 1093003 attack 75 /
  benign 0; 1093004 attack-login 35 / benign 0.
- Limits: a guesser slower than 10 a minute (1093001/1093002) or 5 failures a minute (1093003/1093004) is missed; the dataset's pace
  over its 40 minutes is unknown. The POST rule's margin over the benign trace is 3 (7 vs 10). Field names other than user/login/email/
  uid + password, and failure messages other than "password incorrect"/"Login failed", are missed. Many users behind one NAT address
  can cross the thresholds.

### Web Attack - XSS - sids 1093010, 1093011
- Lab labs/1093010.dvwa_xss: attack.pcap: 8 reflected payloads (script tags in mixed case, img/svg/body/iframe handlers, javascript:
  URLs), 4 stored payloads in the guestbook, 3 DOM payloads in xss_d's default=, one double-encoded try; benign.pcap: names O'Brien,
  Tom & Jerry, "I <3 this lab", "javascript tutorial", "x < y > z", guestbook text naming script and onload, language choices.
- Results: 1093010 attack 12 (8 reflected + 3 DOM + the double-encoded try) / benign 0 (and 0 on the SQLi and brute-force benign
  traces); 1093011 attack 4 (the 4 stored posts) / benign 0.
- Limits: HTML-entity or unicode-escaped payloads, payloads split across parameters, XSS in headers, cookies or JSON bodies, and
  rich-text editors posting real HTML (false positives) are not handled.

### Web Attack - SQL Injection - sids 1093020, 1093021
- Lab labs/1093020.dvwa_sqli: attack.pcap: 9 payloads on DVWA's SQLi page and 5 on the Blind page in about a minute (lone quote,
  tautologies, ORDER BY, UNION SELECT with information_schema, SLEEP, SUBSTRING, subquery); benign.pcap: ids 1-5 and 1, 3, 7, names
  O'Brien, "Rock 'n' roll and blues", "union select menu", "it's 1=1 simple", "Select or drop?".
- Results: 1093020 attack 13 of 14 (the lone quote "1'" is not matched by design) / benign 0 (and 0 on the XSS and brute-force benign
  traces); 1093021 attack 1 (the lone quote's MySQL error) / benign 0. Both are one-shot: the first request of a burst is reported.
- Limits: POST-based injection (DVWA medium) is not covered by 1093020 (no lab trace, so no body rule was written); comment-split
  keywords (UN/**/ION), CHAR()/hex building and time-based payloads using other functions slip through; 1093021 needs a cleartext MySQL
  error and also fires on applications that leak SQL errors.

### Infiltration, internal scan stage - sids 1093030, 1093031, 1093032, 1093033, 1093034, 1093035
- Lab labs/1093030.internal_scan: victim a LAN host (python http.server on 80 and 8080); generator the compromised host with nmap 7.99
  and Metasploit 6.5.13. attack.pcap: `nmap -n -Pn -sS -T4 -p1-1024`, `nmap -n -Pn -O -T4`, `nmap -n -Pn -sV -sC -T4 -p80,8080`;
  attack-connect.pcap: Metasploit auxiliary/scanner/portscan/tcp over 1-1024 with 10 threads (the "portscan" a Meterpreter operator
  runs; kernel SYNs); benign.pcap: 5 browser-like page loads with 6 parallel connections, 3 retries to a closed port, 40 API calls in
  10 s (peak 20 SYN in 5 s).
- Results: 1093030 attack 2006 / attack-connect 0 / benign 0; 1093031 attack 1993 / attack-connect 993 / benign 0; 1093032
  attack-connect 924 / attack 1936 / benign 0; 1093033 attack 4 / benign 0; 1093034 attack 1 / benign 0; 1093035 attack 57 / benign 0.
  All also 0 on the XSS and brute-force benign traces.
- Limits: one victim host, so "all internal clients" was traced as one host; nmap's ARP host discovery on a LAN is invisible to these
  rules; slow scans (-T0/-T1), filtered hosts (no resets) and scans run through the Meterpreter session's routing from a host outside
  HOME_NET are missed; detection_filter counts packets, not distinct ports or hosts, so a busy proxy or NAT inside HOME_NET can cross
  1093032; nmap with a custom http.useragent evades 1093035.

### Infiltration, Metasploit/Meterpreter stage - sids 1093040, 1093041, 1093042, 1093043
- Lab labs/1093040.meterpreter_stage: the real multi/handler (Metasploit 6.5.13) serving windows/meterpreter/reverse_tcp (attack.pcap,
  207034-byte stage), windows/x64/meterpreter/reverse_tcp (attack-x64.pcap, 262330 bytes), python/meterpreter/reverse_tcp
  (attack-python.pcap, 34544 bytes) and osx/x64/meterpreter/reverse_tcp (attack-osx.pcap, 904857 bytes) to a non-executing stager
  emulator; benign.pcap: a file service on the same ports pushing a length-prefixed benign PE (pip's t32.exe) and a 20 kB base64 job of a
  default-level zlib stream, and an HTTP download of a benign PE.
- Results: 1093040 attack 1 / benign 0 (and 0 on the x64, python and osx traces); 1093041 attack-x64 1 / benign 0; 1093042
  attack-python 1 / benign 0; 1093043 attack-osx 1 / benign 0. Each also 0 on the scan and XSS benign traces.
- Session stage: with reverse_tcp the stage and the Meterpreter session use the same TCP connection (the stager hands its socket to
  metsrv), so each stage alert is raised on the session's own flow; it marks the start of the session, not its later traffic.
- Era check (public source, tags 4.14.25 and 4.15.0, mid-2017): the x86 MZ bootstrap matched by 1093040 is already in
  meterpreter_loader.rb; the 2017 Python stager ran exec(d) on the plain meterpreter.py source, so 1093042 (base64+zlib) targets later
  Metasploit releases and would miss a 2017 Python stage. No rule was written for the old Python format (no lab trace to test it).
- Limits: the Vista host's stager type is not in the description (reverse_tcp assumed, x86 and x64 covered); reverse_http(s) and
  stageless payloads, stage encryption or encoding (StageEncoder, EnableStageEncoding), and the Meterpreter session that follows are not
  covered (no live session in the lab). 1093042 is a heuristic: any server that first pushes base64 of a best-compression zlib stream
  would match. The malicious-file downloads (Dropbox over HTTPS; the Mac "Cool disk" on removable media) have no cleartext network
  signal: GAP, no rule.

## How the attack works and how the rule detects it

### Rules 1093001, 1093002, 1093003 and 1093004 - Web Attack - Brute Force against DVWA

**Attack.** A Selenium-driven browser submits DVWA's login forms again and again with a user name and a guessed password: the Brute
Force page sends the form by GET (username, password, Login=Login in the query) and answers "Username and/or password incorrect.";
login.php sends a POST with a CSRF user_token and redirects a failed login back to a page that says "Login failed".

**Signal.** HTTP requests carrying password= and a user field, in the URI (1093001) or the POST body (1093002), more than 10 in 60 s
from one source; the application's failure replies, "password incorrect" (1093003) or "Login failed" (1093004), more than 5 in 60 s
to one client. Distinctive because a person submits a login once or retries a few typos seconds apart.

**Rule logic.** 1093001: `http_uri; content:"password=",nocase,fast_pattern; pcre:"/[?&](?:user(?:name)?|login|email|uid)=/i";
detection_filter:track by_src, count 10, seconds 60`. 1093002: the same on `http_method POST; http_client_body`. 1093003/1093004:
`flow:to_client,established; file_data; content:"password incorrect"|"Login failed",nocase; detection_filter:track by_dst, count 5,
seconds 60`.

**Look-alikes.** People logging in with typos (benign trace: 4 GET logins, 7 POSTs, at most 4 failures a minute) stay under the
thresholds. Many users behind one NAT address, load tests and sign-up forms posted in bulk can cross them.

**Evasions.** Guessing slower than 10 a minute (or 5 failures a minute), spreading guesses over many source addresses, other field
names, other failure texts, HTTPS.

**Sources.**
- Attack: https://github.com/digininja/DVWA/blob/master/vulnerabilities/brute/source/low.php — GET login form, "Username and/or password incorrect."
- Attack: https://github.com/digininja/DVWA/blob/master/login.php — POST login with user_token, "Login failed"
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET POLICY Login Credentials Possibly Passed in URI / POST Data (sids 2009001, 2009004: one-shot, no rate)

**References.**
- ATT&CK: T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing
- CAPEC: CAPEC-49 https://capec.mitre.org/data/definitions/49.html — Password Brute Forcing; CAPEC-112 https://capec.mitre.org/data/definitions/112.html — Brute Force
- CVE: none found — searched: cve.org (DVWA is deliberately vulnerable; password guessing exploits no vulnerability)

### Rules 1093010 and 1093011 - Web Attack - XSS against DVWA

**Attack.** At security level low DVWA writes the name parameter (xss_r) and the guestbook fields (xss_s) into its pages without
escaping, and xss_d writes the default parameter into the document from JavaScript. The attacker sends markup that runs script: a
script tag, a tag with an on-event handler, an svg or iframe tag, or a javascript: URL, typed into the form or put in the URL.

**Signal.** That markup in the percent-decoded request URI (1093010, reflected and DOM; also a still-encoded %3cscript left by a
double-encoded try) or in the request body (1093011, stored). Distinctive because ordinary parameters and form fields carry text, not
tags with event handlers.

**Rule logic.** Both `alert http`, `flow:to_server,established`, no threshold. 1093010: `http_uri; pcre:"/(?:<|%3c)\s*script\b|<\s*[a-z]
[a-z0-9]*\b[^>]*?[\s\x2f]on[a-z]{3,}\s*=|<\s*(?:iframe|svg)\b|javascript\s*:|document\.cookie/i"`. 1093011: `http_client_body` with the same
alternatives written for raw and percent-encoded forms and plus signs as spaces.

**Look-alikes.** Names with quotes and ampersands, "I <3 this lab", "x < y > z", text that names script, javascript or onload without
markup: all silent in the benign trace. Rich-text editors that post real HTML with event attributes would fire 1093011.

**Evasions.** HTML entities or unicode escapes the server decodes, payloads split across parameters, XSS in headers, cookies or JSON
bodies, HTTPS.

**Sources.**
- Attack: https://github.com/digininja/DVWA/blob/master/vulnerabilities/xss_r/source/low.php — reflected sink
- Attack: https://github.com/digininja/DVWA/blob/master/vulnerabilities/xss_s/source/low.php — stored sink
- Attack: https://github.com/digininja/DVWA/blob/master/vulnerabilities/xss_d/index.php — DOM sink
- Detection: none found — searched: ET Open emerging-all.rules (its XSS rules are per application; "ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt" replayed here gave 0 alerts on the XSS trace)

**References.**
- ATT&CK: T1059.007 https://attack.mitre.org/techniques/T1059/007/ — Command and Scripting Interpreter: JavaScript; T1190 https://attack.mitre.org/techniques/T1190/ — Exploit Public-Facing Application
- CAPEC: CAPEC-63 https://capec.mitre.org/data/definitions/63.html — Cross-Site Scripting (XSS); CAPEC-591 https://capec.mitre.org/data/definitions/591.html — Reflected XSS; CAPEC-592 https://capec.mitre.org/data/definitions/592.html — Stored XSS
- CVE: none found — searched: cve.org (DVWA is deliberately vulnerable)

### Rules 1093020 and 1093021 - Web Attack - SQL Injection against DVWA

**Attack.** DVWA's SQL Injection page builds SELECT first_name, last_name FROM users WHERE user_id = '$id' from the id parameter and
prints MySQL errors; the Blind page runs the same query and only says whether the user exists. The attacker closes the quote and
appends a tautology, ORDER BY, UNION SELECT, a subquery, SLEEP or SUBSTRING, in a short burst.

**Signal.** SQL syntax in the percent-decoded request URI (1093020): AND/OR with a comparison after a quote, bracket or number; ORDER
BY, GROUP BY, HAVING or a comment after a quote; UNION SELECT with a column list; a bracketed SELECT; information_schema; SLEEP,
BENCHMARK, EXTRACTVALUE, UPDATEXML, LOAD_FILE; WAITFOR DELAY. And the MySQL parse error a broken query prints (1093021).
Distinctive because ordinary query strings carry values, not SQL operators after a closing quote, and production pages do not print
raw database errors.

**Rule logic.** Both `alert http`, one-shot (no threshold), so a 2-minute burst is caught from its first request. 1093020:
`flow:to_server,established; http_uri; pcre` with the alternatives above. 1093021: `flow:to_client,established; file_data;
content:"You have an error in your SQL syntax",fast_pattern`.

**Look-alikes.** O'Brien, "Rock 'n' roll and blues", "union select menu", "it's 1=1 simple", "Select or drop?" and plain ids are
silent. A lone quote in a name is not matched by 1093020 by design; 1093021 catches the error it causes on a vulnerable page.
Applications that leak SQL errors for their own bugs fire 1093021.

**Evasions.** POST-based injection (no body rule), comment-split keywords, CHAR()/hex building, other time functions, HTTPS, databases
other than MySQL for 1093021.

**Sources.**
- Attack: https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli/source/low.php — quoted id, mysqli_error printed
- Attack: https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli_blind/source/low.php — blind variant
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET WEB_SERVER SQL Errors in HTTP 200 Response (error in your SQL syntax), sid 2016672; per-application UNION SELECT rules

**References.**
- ATT&CK: T1190 https://attack.mitre.org/techniques/T1190/ — Exploit Public-Facing Application
- CAPEC: CAPEC-66 https://capec.mitre.org/data/definitions/66.html — SQL Injection
- CVE: none found — searched: cve.org (DVWA is deliberately vulnerable)

### Rules 1093030, 1093031, 1093032, 1093033, 1093034 and 1093035 - Infiltration: internal port scan from the compromised host

**Attack.** After the compromise the attacker maps the internal network from the victim host: a portscan (Metasploit's TCP portscan
module run through the session, full kernel connects) and nmap scans (SYN scan, OS detection, version detection with scripts)
against every internal client.

**Signal.** nmap's raw SYN probes carry window 1024 (more than 20 in 2 s from one source, 1093030); closed ports answer each SYN with
RST/ACK seq 0 (more than 30 in 3 s to the scanner, 1093031); any SYN fan-out above 100 in 5 s from one internal source (1093032,
the connect scan); nmap OS probes with impossible flag and window combinations, T3 SYN+FIN+PSH+URG window 256 (1093033) and ECN
SYN+ECE+CWR window 3 (1093034); the NSE HTTP User-Agent (1093035). Distinctive because real stacks never use these windows and flag
sets, and clients open a few dozen connections at most in seconds.

**Rule logic.** 1093030: `$HOME_NET -> $HOME_NET; flow:stateless; flags:S,CE; window:1024; detection_filter by_src 20/2 s`. 1093031:
`flags:RA,CE; seq:0; detection_filter by_dst 30/3 s`. 1093032: `flags:S,CE; detection_filter by_src 100/5 s`. 1093033: `flags:SFPU;
window:256`. 1093034: `flags:SCE; window:3`. 1093035: `alert http; http_header:field user-agent; content:"Nmap Scripting Engine"`.

**Look-alikes.** Browser-like parallel page loads, API bursts (peak 20 SYN in 5 s) and retries to a closed port: silent. Busy proxies,
NAT gateways, monitoring or inventory scanners inside HOME_NET can fire 1093030-1093032.

**Evasions.** Slow timing (-T0/-T1), filtered hosts (no resets), a custom http.useragent, scans tunnelled through the session from
outside HOME_NET, ARP-only host discovery.

**Sources.**
- Attack: https://nmap.org/book/man-port-scanning-techniques.html — SYN and connect scans
- Attack: https://github.com/nmap/nmap/blob/master/osscan2.cc — OS probe flags and windows (prbWindowSz)
- Attack: https://github.com/nmap/nmap/blob/master/tcpip.cc — raw probes built with window 1024
- Attack: https://github.com/nmap/nmap/blob/master/nselib/http.lua — NSE User-Agent
- Detection: https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1 — a closed port answers <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET SCAN NMAP -sS window 1024 (2009582), GPL SCAN nmap fingerprint attempt, ET SCAN Nmap Scripting Engine User-Agent Detected

**References.**
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery; T1018 https://attack.mitre.org/techniques/T1018/ — Remote System Discovery
- CAPEC: CAPEC-300 https://capec.mitre.org/data/definitions/300.html — Port Scanning
- CVE: none found — searched: cve.org (scanning exploits no vulnerability)

### Rules 1093040, 1093041, 1093042 and 1093043 - Infiltration: Metasploit Meterpreter stage

**Attack.** The victim runs a downloaded file (Vista) or opens a malicious file (Mac) holding a small Metasploit reverse_tcp stager.
It connects back to the attacker's multi/handler, which sends the Meterpreter stage: for Windows a 4-byte length and the metsrv DLL whose
DOS header is overwritten with a bootstrap that calls its ReflectiveLoader; for Python a 4-byte length and base64 of the zlib-compressed
Meterpreter; for macOS x64 a mid-stager that maps memory and receives the Mach-O Meterpreter. The stager runs it and the attacker gets a
Meterpreter session (reverse shell).

**Signal.** Data pushed by the server side of a connection with no application protocol, at the head of a segment (or after the
length): "MZ" + E8 00 00 00 00 5B 52 45 55 89 E5 81 C3 (x86 bootstrap, 1093040); "MZ" + 41 52 55 48 89 E5 48 83 EC 20 48 83 E4 F0 E8
00 00 00 00 5B (x64 bootstrap, 1093041); "eNr" followed by at least 1000 base64 characters (1093042); the osx mid-stager prologue
followed by mov rdx,7; mov r10,0x1002; xor r8; xor r9; mov eax,0x20000C5; syscall (1093043). Distinctive because a genuine PE's DOS
header holds no code, and machine code or compressed script pushed by a server before the client says anything is a stager's protocol.

**Rule logic.** All `alert tcp any any -> any any`, `flow:to_client,established`, no threshold. 1093040: `content:"MZ|E8 00 00 00 00 5B
52 45 55 89 E5 81 C3|",depth 17`. 1093041: `content:"MZARUH|89 E5 48 83 EC 20 48 83 E4 F0 E8 00 00 00 00 5B|",depth 26`. 1093042:
`content:"eNr",depth 7; pcre:"/^(?:[\x00-\xff]{4})?eNr[A-Za-z0-9+\x2f]{1000}/"`. 1093043: `content:"|57 48 31 FF 48 C7 C6|",depth 7;
content:"|48 C7 C2 07 00 00 00 49 C7 C2 02 10 00 00 4D 31 C0 4D 31 C9 B8 C5 00 00 02 0F 05|",distance 4,within 27`.

**Look-alikes.** A file service pushing a length-prefixed benign PE on the same port, a 20 kB base64 job of a default-level zlib
stream ("eJ"), an HTTP download of a PE: all silent. A server that first pushes base64 of a best-compression zlib stream would fire
1093042. 1093042 matches the base64+zlib encoding of current Metasploit only; the 2017 releases pushed plain meterpreter.py source.

**Evasions.** reverse_http(s) and other transports, stageless payloads, stage encoding or encryption, a custom loader, other platforms'
stages, and everything after the stage (the session itself is not inspected).

**Sources.**
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/windows/meterpreter_loader.rb — x86 MZ bootstrap patched into the DOS header
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/windows/x64/meterpreter_loader_x64.rb — x64 MZ bootstrap
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/python/reverse_tcp.rb — big-endian length, exec(zlib.decompress(base64.b64decode(d)))
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/modules/payloads/stages/osx/x64/meterpreter.rb — osx mid-stager (mmap, recvfrom) then the Mach-O
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/stager.rb — the handler sends the stage over the connection
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET ATTACK_RESPONSE Metasploit/Meterpreter - Sending metsrv.dll to Compromised Host (2009581, 2010454; 0 alerts on these stages)

**References.**
- ATT&CK: T1105 https://attack.mitre.org/techniques/T1105/ — Ingress Tool Transfer; T1571 https://attack.mitre.org/techniques/T1571/ — Non-Standard Port; T1204.002 https://attack.mitre.org/techniques/T1204/002/ — User Execution: Malicious File
- CAPEC: none found — searched: fetch_intel.py T1204.002 --capec (no pattern), capec.mitre.org (no stage-delivery pattern)
- CVE: none found — searched: cve.org (the victim runs the file; no vulnerability is exploited)

## Lab traces (lab/snort/traces/, all cyberlab lab captures under cyberlab 43630bd)

| lab / trace | frames | bytes | sha256 (first 16) | in repo |
|---|---|---|---|---|
| 1093001.dvwa_brute_force / attack.pcap | 615 | 482181 | 778bbb5ece116939 | yes |
| 1093001.dvwa_brute_force / attack-login.pcap | 482 | 264871 | 85360c85267b8f24 | yes |
| 1093001.dvwa_brute_force / benign.pcap | 293 | 144846 | 9497ea944a426e6c | yes |
| 1093010.dvwa_xss / attack.pcap | 207 | 139081 | 00fbddaacb98fa1a | yes |
| 1093010.dvwa_xss / benign.pcap | 177 | 129150 | c0343ddbd03e478a | yes |
| 1093020.dvwa_sqli / attack.pcap | 186 | 135494 | 891e2a9b2603cbca | yes |
| 1093020.dvwa_sqli / benign.pcap | 184 | 134418 | d5bc0a33806bb0ab | yes |
| 1093030.internal_scan / attack.pcap | 4907 | 407679 | b63d9331becd113a | yes |
| 1093030.internal_scan / attack-connect.pcap | 2052 | 164212 | 206e38d30062c422 | yes |
| 1093030.internal_scan / benign.pcap | 919 | 103736 | 635c22bd92fc35a6 | yes |
| 1093040.meterpreter_stage / attack.pcap | 59 | 214147 | 0bdf46eb73b92a26 | no (lg-remote) |
| 1093040.meterpreter_stage / attack-x64.pcap | 64 | 269764 | ed9a5dec65ec3038 | no (lg-remote) |
| 1093040.meterpreter_stage / attack-python.pcap | 45 | 40424 | d28c3f19029c47f1 | no (lg-remote) |
| 1093040.meterpreter_stage / attack-osx.pcap | 106 | 913885 | 1f76a36e5272c2c0 | no (lg-remote) |
| 1093040.meterpreter_stage / benign.pcap | 118 | 424310 | c7442147865c1e89 | yes |

Full hashes: lab/snort/traces/SHA256SUMS and lab/snort/traces/REMOTE-ONLY.txt. Provenance sidecars, cyberlab verify.json, generator logs
and trace documents (<trace>.md) are next to each pcap; lab definitions (mission.md, mechanism.md, expect.json, docker-compose.yml,
generator and victim files) are in lab/snort/labs/<lab>/.

## Cross-fire (all 18 rules loaded, every trace)

Every benign trace: 0 alerts from any rule. Each attack trace fires only its own attack's rules (brute force: 1093001+1093003 on
attack.pcap, 1093002+1093004 on attack-login.pcap; XSS: 1093010+1093011; SQLi: 1093020+1093021; scan: 1093030-1093035 on attack.pcap,
1093031+1093032 on attack-connect.pcap; each Meterpreter trace exactly its own stage rule). Raw output: lab/snort/test-results/crossfire.txt.

## Existing-rule comparison (9 ET Open rules, converted with snort2lua, same traces)

| ET rule | fires on | benign |
|---|---|---|
| 2009001 Login Credentials Possibly Passed in URI | brute attack.pcap 81 | brute benign 4 (one-shot policy rule) |
| 2009004 Login Credentials Possibly Passed in POST Data | attack-login.pcap 42, every DVWA trace's setup login | 7 on brute benign, 1 on each other DVWA benign |
| 2016672 SQL Errors in HTTP 200 Response | sqli attack.pcap 1 | 0 |
| 2009582 NMAP -sS window 1024 | scan attack.pcap 2026 | 0 |
| 2009358 Nmap Scripting Engine User-Agent Detected / 2024364 Possible Nmap User-Agent Observed | scan attack.pcap 57 / 57 | 0 |
| 2009714 Script tag in URI XSS | 0 | 0 |
| 2009581 / 2010454 Sending metsrv.dll | 0 on all four Meterpreter traces | 0 |

None of the ET rules covers the connect scan (attack-connect.pcap: 0) or the current Meterpreter stages. Raw output:
lab/snort/test-results/et-compare.txt (rules: et-selected.snort2.rules, et-selected.snort3.rules).

## Commands (lg-remote)

    W=~/experiments/cic-ids2017-rulegen/snort; . $W/paths.env   # WORK, R (scratch repo), S (skill scripts), CYBERLAB_DIR, CL
    git -C ~/workspace/montimage-projects/cyberlab pull --ff-only; git -C $CYBERLAB_DIR log -1 --oneline; $S/cyberlab_deps.sh probe --repo $R
    $S/snort.sh image; $S/snort.sh info; $S/regression.sh --repo $R --out $WORK/regression-baseline.txt
    python3 $S/fetch_intel.py <T-id|CAPEC-n> [--capec]; curl -fsSL -o $W/intel/<file> <source URL>
    $CL/cyberlab check $R/labs/<lab>; CYBERLAB_TIMEOUT=1800 $CL/cyberlab run $R/labs/<lab> <mode>; $CL/cyberlab verify $R/labs/<lab>; $CL/cyberlab doc $R/labs/<lab>
    $S/test_rule.sh --rule $R/rules/<sid>.<name>.rules --sid <sid> --attack <pcap>... --benign <pcap>... --evidence $WORK/evidence/<sid>-iter-final
    $S/register_test.sh --repo $R --sid <sid> --name <sid>.<name> --lab $R/labs/<lab>; $S/regression.sh --repo $R --out $WORK/regression-after.txt
    $S/snort.sh replay --rules $W/crossfire/cic-ids2017.rules --pcap <pcap> --out <dir>; $S/snort.sh count --alerts <dir>/alert_json.txt
    snort2lua -c compare/et-selected.snort2.rules -r compare/et-selected.snort3.rules   (inside the Snort image, --network none)
    python3 $S/check_attack_signal.py --report rulegen/snort.md --rule rules/<each>.rules
    S=<skills/snort-rule-generator/scripts> lab/snort/run_tests.sh [<dir with the 4 Meterpreter attack pcaps>] reruns lint and test_rule.sh from this bundle
      (run on lg-remote from a copy of the bundle in $W/bundle-check: lint PASS, 18 of 18 RESULT PASS).
Every command run on lg-remote is in lg-remote:~/experiments/cic-ids2017-rulegen/snort/commands.log (one line each, timestamped; the
first ssh call's listing commands were appended afterwards, marked [backfilled]); a copy is lab/snort/commands.log.

## Unattended questions (recommended answer taken)

1. Rules repo: shared copy or scratch repo? -> **Scratch repo** in the work dir.
2. Traces: cyberlab lab captures or crafted? -> **Lab captures** for every rule (rates, framing and stage bytes need real tools).
3. Brute force: which DVWA form? -> **both** the Brute Force page (GET) and login.php (POST); thresholds by source, 10 per 60 s for
   requests and 5 per 60 s for failure replies, set from the benign upper bound, not from the lab attacker's speed.
4. XSS: which modules? -> reflected, stored and DOM.
5. SQL injection: one-shot or threshold? -> **one-shot** (short burst); the lone-quote probe is left to the error-reply rule.
6. Infiltration, Meterpreter: live session or stage only? -> **stage only** (cyberlab safety rule 2); x86, x64, python and osx stages,
   reverse_tcp; port 4444 is the tool default and the rules do not depend on it.
7. Infiltration, scan: which tools? -> nmap -sS, -O, -sV -sC and Metasploit's TCP portscan; one LAN victim host.
8. Dropbox download and the Mac "Cool disk": rules? -> **no** (HTTPS and removable media: no cleartext network signal; GAP).
9. Open a PR or comment on the issue? -> **No** (unattended; files left uncommitted in the checkout).

## Uncertainty

- No rule was replayed on the dataset (by design). Detection on the CIC-IDS2017 Thursday captures, which may use other tool versions,
  rates, payloads, Metasploit payload types or transports, is UNTESTED.
- The brute-force pace of the dataset is unknown; the thresholds catch anything faster than 10 guesses (or 5 failures) a minute.
- Metasploit era: the lab ran 6.5.13. At the 2017 tags 4.14.25 and 4.15.0 the x86 stage bootstrap (1093040) is the same, the Python
  stage was plain source (1093042 would miss it); x64 and osx stages were not checked against 2017 source.
- Thresholds come from the tools' sources and the lab benign traces, not from a large benign corpus; free-text rules (1093010, 1093011,
  1093020), rate rules (1093001-1093004, 1093030-1093032) and the heuristic 1093042 may show false positives on real benign days.
- Cyberlab isolation is Docker-level (runc), not a VM. Built lab images are kept on lg-remote for reruns (`cyberlab status` lists them).

## Summary

```json
{
 "engine": "Snort 3.7.3.0",
 "rules_written": 18,
 "attacks": {"Web Attack - Brute Force": [1093001, 1093002, 1093003, 1093004], "Web Attack - XSS": [1093010, 1093011],
             "Web Attack - SQL Injection": [1093020, 1093021],
             "Infiltration (internal scan)": [1093030, 1093031, 1093032, 1093033, 1093034, 1093035],
             "Infiltration (Meterpreter stage)": [1093040, 1093041, 1093042, 1093043]},
 "not_covered": ["Dropbox download over HTTPS", "Mac 'Cool disk' delivery", "Meterpreter session traffic after the stage"],
 "lab_results": "test_rule.sh RESULT PASS for all 18; every benign trace 0 alerts from all rules",
 "registered_tests": 13,
 "regression": "0 failing of 13"
}
```
