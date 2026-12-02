# NetworkEnterprise-US26 pilot (issue #91) - Snort 3 rules

Engine: Snort 3.7.3.0 (image snort-rule-generator/snort:3.7.3.0, id d3fd490660a5), run only on lg-remote through
skills/snort-rule-generator/scripts/snort.sh. Skill: snort-rule-generator v1.4.0, **unattended** mode (no push, no PR, no issue).
Traces: cyberlab skill (montimage-projects/cyberlab, checkout e2efb82, cyberlab v1.5.0), lab captures only, no crafted trace.
Work dir: lg-remote:~/experiments/attack-us26-rulegen/snort/ (per technique: T1046/, T1190/, T1203/, T1210/, T1498.001/, each with
paths.env and evidence/<sid>-iter-<n>/; scratch rules repo repo/; source intel intel/; cross-fire run crossfire/).

Result: **20 rules, all PASS** on the skill's own checks (prelint, shape, lint, cyberlab provenance and verify, runtime, attack fires,
benign silent) on real lab captures. Every technique got at least one rule; none was skipped. Each rule is at most PARTIAL as a claim
about the dataset: the lab tools are real (nmap, rsh, sqlmap, DVWA, Selenium/Chromium, both Ares versions) except LOIC, which was
re-implemented from its source, and none of the traces is the dataset's own traffic.

## Fairness statement

Given (and nothing else about the dataset): the five technique ids and their one-line descriptions from the task:
T1046 "Multiple scanning activities, including Remote Shell attempts based on reconnaissance of the victim network";
T1190 HTTP "SQL Injection" against DVWA; T1203 "Botnet attack", tool "Ares, Screenshot and key logging"; T1210 HTTP
"Web application attack", "DVWA, In-house selenium framework"; T1498.001 HTTP flood (LOIC) and TCP flood (LOIC); that they
derive from CSE-CIC-IDS2018; and the issue text of #91 (dataset layout and the paper's published aggregate numbers).

Not opened, listed, read or replayed: anything under lg-remote ~/datasets/attack-us26 or ~/experiments/attack-us26, any
CSE-CIC-IDS2018 pcap, CSV, label file or description page, the dataset's flow labels, and the paper's per-technique tables. No
directory listing of those paths was run. Rules were written from the attack tools' source code and docs, RFCs, MITRE pages and
public rule sets, and tested only on traces made in this run by cyberlab labs in the work dir above.

Looked at in this run (all fetched on lg-remote, 2026-12-02):
- MITRE ATT&CK through fetch_intel.py: T1046, T1190, T1203, T1210, T1498, T1498.001, T1071.001, T1110.001 (attack.mitre.org);
  CAPEC through fetch_intel.py: CAPEC-49, 63, 66, 88, 112, 125, 126, 300, 482, 488 and the T-id to CAPEC mapping (mitre/cti STIX bundle).
- Tool sources: sweetsoftware/Ares (master tree, agent.py, template_config.py, server/api, server/ares.py, README; commit history; the
  2016 tree at 65503b3840: agent/python/*, modules keylogger/screenshot/upload/persistence/runcmd, server/server.py, conf/server.conf,
  db_init.py, templates; agent.py at 38470a7054, e53f1b2317, 2403addfb8); NewEraCracker/LOIC (master: HTTPFlooder.cs, XXPFlooder.cs,
  Functions.cs, frmMain.cs, frmMain.Designer.cs, Help http.html/tcp.html; HTTPFlooder.cs at e1bca74cae; frmMain.Designer.cs at
  b2583479f9; commit history); nmap/nmap (scan_engine_raw.cc, scan_engine.cc, NmapOps.cc, tcpip.cc, nmap.h); digininja/DVWA
  (sqli, brute, exec, xss_r, xss_s, fi low.php; login.php; README); sqlmapproject/sqlmap lib/core/settings.py.
- Specs and manuals: RFC 9293, RFC 9112, FreeBSD rshd(8), nmap reference guide (port scanning techniques).
- Existing rules: ET Open emerging-all.rules (rules.emergingthreats.net/open/snort-2.9.0, grep only).

## Setup and deviations from the skill

- Rules repo: a scratch repo lg-remote:~/experiments/attack-us26-rulegen/snort/repo (git init, .snort-rule-generator marker,
  rules/ tests/ labs/), not the shared remote copy, because other agents work there and the skill's Steps 0/5/7 write into `$R`.
  Repo sync skipped (local-only repo, no origin: ASSUMED: local-only repo). Finished files were copied into this bundle.
- cyberlab: `cyberlab_deps.sh probe` printed "unavailable" until CYBERLAB_DIR pointed at the clone in the work dir; then
  "local checkout". Labs were written by hand from the cyberlab templates' contract (`cyberlab new` not used); every lab passed
  `cyberlab check` (isolation policy) and every trace `cyberlab run` + `verify` (RESULT PASS) with no packet dropped.
- One lab per technique (two for T1498.001, two for Ares: 2016 and 2017 servers) instead of one per rule; rules of a technique share
  their lab. The T1210 lab has one attack trace per DVWA module (attack-brute/-cmdi/-xss/-lfi) so each stays under 1 MB.
- Step 7: register_test.sh registered 14 rules as 14 tests (2 of them also hold the Ares v2017 pcaps, --variant v2017); regression.sh: 0 failing of 14.
  Not registered: 1091011 (it fires on attack-manual.pcap, not on the lab's attack.pcap that register_test.sh requires) and
  1091020-1091024 (the T1210 lab has no attack.pcap). test_rule.sh passed for all 20.
- Per-technique work files: the skill's $WORK/brief.md, research.md, attack-signal.md, questions.md and report.md were not written
  as separate files; their content is consolidated in this file (fairness and sources = research, "How the attack works" = the
  attack-signal explanation, "Unattended questions" = questions.md, the rest = report). The Step 3 `--explanation` gate was replaced by
  the stricter `--report` check on this file with every rule file. Raw fetch_intel output is in the work dir (intel/*.txt).
- `check_attack_signal.py` was run on this file (section below) with all 20 rule files: RESULT PASS.

## Engine findings (feasibility, Snort 3.7.3.0 stock snort.lua)

1. **Port-80 streams are reassembled by http_inspect, so per-segment rules do not see a TCP data flood.** On the LOIC TCP flood
   (1500 sends of 12 bytes on 10 connections to port 80), a plain `content:"U dun goofed"` rule alerted 10 times (once per
   connection) and a `dsize:1<>64` rule never alerted; `probe` showed http_inspect inspections=30, stream_tcp rebuilt_packets=30.
   Rules with `flow:...,no_stream` run on the first data segment of each flow only. So 1091052/1091053 count connections, not segments.
2. `http_client_body` is percent-decoded by http_inspect (plus signs are kept): `content:"%7C"` did not match a body sent as
   "127.0.0.1+%7C+uname", `content:"127.0.0.1+|7C|+uname"` did. Body rules match both raw and encoded forms.
3. `http_raw_header` does not include the final CRLF; `file_data` holds gzip-decoded bodies (DVWA replies are gzip).
4. A rule using `http_raw_header` without `service:http` loads with a warning and never fires on port-80 traffic.
5. Semicolons and escapes inside pcre: written as \x3b, \x2f, \x28, \x29 to keep the Snort 3 parser happy.

## Rules

| sid | file | technique | logic |
|---|---|---|---|
| 1091001 | rules/1091001.closed_port_reset_storm.rules | T1046 | >30 RST/ACK with seq 0 to one host in 3 s |
| 1091002 | rules/1091002.nmap_syn_probe_window_1024.rules | T1046 | >20 SYN with window 1024 from one source in 2 s |
| 1091003 | rules/1091003.rsh_remote_shell_request.rules | T1046 | rsh request (stderr port, users, command) from a privileged port to 514 |
| 1091010 | rules/1091010.sqli_in_http_uri.rules | T1190 | SQL syntax after a closing quote, UNION SELECT, injection functions in http_uri |
| 1091011 | rules/1091011.sqli_in_http_body.rules | T1190 | the same in http_client_body |
| 1091012 | rules/1091012.sqlmap_user_agent.rules | T1190 | User-Agent starts "sqlmap/" |
| 1091013 | rules/1091013.mysql_syntax_error_in_response.rules | T1190 | "You have an error in your SQL syntax" in a reply body |
| 1091020 | rules/1091020.xss_in_http_uri.rules | T1210 | script tag, on-event handler, javascript:, iframe, document.cookie in http_uri |
| 1091021 | rules/1091021.xss_in_http_body.rules | T1210 | the same in http_client_body |
| 1091022 | rules/1091022.os_command_injection_in_form.rules | T1210 | form value with ; | && backtick $( then a shell command |
| 1091023 | rules/1091023.path_traversal_file_inclusion_uri.rules | T1210 | ../../, =/etc/passwd, php:// etc. in http_raw_uri |
| 1091024 | rules/1091024.password_in_query_brute_force.rules | T1210 | >10 URIs with password= from one source in 60 s |
| 1091030 | rules/1091030.ares_c2_server_header.rules | T1203 | response Server header exactly "Ares" |
| 1091031 | rules/1091031.ares_agent_pop_beacon.rules | T1203 | GET /api/pop?botid=..&sysinfo= (Ares 2016) |
| 1091032 | rules/1091032.ares_agent_hello_beacon.rules | T1203 | POST /api/ID/hello with JSON "platform" (Ares 2017) |
| 1091033 | rules/1091033.ares_agent_report_upload.rules | T1203 | POST /api/[ID/]report|upload with botid=/output= or part "uploaded" |
| 1091050 | rules/1091050.loic_http_flood_header_block.rules | T1498.001 (HTTP) | LOIC header block (both generations), >20 in 1 s by source |
| 1091051 | rules/1091051.http_connection_flood.rules | T1498.001 (HTTP) | >50 SYN to an $HTTP_PORTS port from one source in 1 s |
| 1091052 | rules/1091052.loic_tcp_flood_default_message.rules | T1498.001 (TCP) | "U dun goofed" on >3 connections/chunks in 5 s by source |
| 1091053 | rules/1091053.non_http_data_to_web_port.rules | T1498.001 (TCP) | first data of >5 connections to a web port in 10 s is neither an HTTP method nor a TLS record |

All rules lint clean alone and together (rules combined: lab/snort/test-results/attack-us26.rules). NOTE lint-perf "no fast
pattern" for 1091001, 1091002, 1091003, 1091010, 1091011, 1091020-1091023, 1091051, 1091053 (header-only or pcre-only rules).

## Per technique

### T1046 Network Service Discovery - sids 1091001, 1091002, 1091003
- Lab labs/1091001.network_service_discovery: victim Debian 12 (python3 http.server :80, openbsd-inetd + rsh-redone in.rshd :514);
  generator Debian 12 with nmap and rsh-redone-client. attack.pcap: `nmap -n -Pn -sS -T4 -p1-1024`, `nmap -sV -p80,514`, then
  `rsh -l <user> victim id` for root, admin, oracle, test. benign.pcap: 10 HTTP GETs at 0.5 s, 3 connects to closed port 8081.
- Results: 1091001 attack 991 / benign 0; 1091002 attack 1006 / benign 0; 1091003 attack 4 / benign 0.
- "Remote Shell attempts" was read as BSD rsh (TCP 514) logins after the scan found the service (ASSUMED, question 3).
- Limits: a slow scan (-T0/-T1), a connect scan (-sT: OS window, sid 1091002 misses, 1091001 still sees resets), a filtered host (no
  resets), other raw scanners (masscan/zmap windows), and SSH/telnet "remote shell" attempts are not covered.

### T1190 SQL injection (DVWA) - sids 1091010, 1091011, 1091012, 1091013
- Lab labs/1091010.dvwa_sqli: victim vulnerables/web-dvwa (sha256:dae203fe1164); generator python:3.12-slim + sqlmap 1.10.11.
  attack.pcap: sqlmap `--technique=BEU --banner --current-user` on id; attack-manual.pcap: 4 GET and 2 POST classic payloads with a
  Firefox User-Agent; benign.pcap: id=1..5 by GET, 2 by POST, a search "union station select menu".
- Results: 1091010 sqlmap 150 / manual 3 (of 4: the lone quote "1'" is not matched by design) / benign 0; 1091011 manual 2 / benign 0;
  1091012 sqlmap 181 / manual 0 / benign 0; 1091013 sqlmap 34 / manual 1 / benign 0.
- Limits: time-based-only or heavily encoded payloads (comments inside keywords, CHAR() building) can slip 1091010/1091011;
  sqlmap --random-agent evades 1091012; 1091013 needs the MySQL error text in a cleartext reply.

### T1210 web application attack (DVWA, Selenium) - sids 1091020, 1091021, 1091022, 1091023, 1091024
- Lab labs/1091020.dvwa_web_attacks: victim DVWA; generator Selenium 4.54.0 + Debian Chromium headless, filling forms and clicking.
  The task's "Web application attack" was read as an attack on DVWA's other vulnerable modules (brute force, command injection,
  reflected and stored XSS, file inclusion) since SQLi is the T1190 capture (ASSUMED, question 4).
- Results: 1091020 attack-xss 3 / benign 0; 1091021 attack-xss 2 / benign 0; 1091022 attack-cmdi 3 / benign 0; 1091023
  attack-lfi 3 / benign 0; 1091024 attack-brute 6 (16 guesses - 10) / benign 0. Benign also checked on the SQLi lab's benign.pcap.
- Limits: brute force slower than 10 guesses a minute, or posted in a form body, is missed by 1091024; XSS/cmdi with unusual
  encodings (HTML entities, ${IFS}) can slip; CSRF and file upload modules are not covered.

### T1203 "Botnet attack" (Ares) - sids 1091030, 1091031, 1091032, 1091033
- "Screenshot and key logging" points at the 2015-2016 Ares (the only version with keylogger.py and screenshot.py); the 2017
  rewrite changed the protocol. Both were run, real server and real agent: labs/1091030.ares_c2 (65503b3840, CherryPy) and
  labs/1091030.ares_c2-v2017 (886afe27da, Flask). Changes: server bound to 0.0.0.0, polling every 1 s, screen grab stubbed (no
  display), an operator script queues whoami, uname -a, screenshot, upload /etc/hostname (and help in 2016). The 2016 keylogger
  needs pyHook (Windows) and is not loaded by agent.py at that commit: not exercised.
- Results: 1091030 2016 33 / 2017 54 / benign 0 and 0; 1091031 2016 20 / benign 0 (and 0 on the 2017 traces); 1091032 2017 36 /
  benign 0 (and 0 on the 2016 traces); 1091033 2016 5 / 2017 10 / benign 0 and 0.
- Limits: HTTPS C2, a renamed Server header (gunicorn or a reverse proxy in front), or modified agents evade these rules. T1203
  itself (client exploitation) has no network signal in this capture description; the rules detect the botnet's C2 traffic.

### T1498.001 Direct Network Flood (LOIC HTTP and TCP) - sids 1091050, 1091051, 1091052, 1091053
- LOIC is a .NET WinForms GUI; its HTTP and TCP flood loops were re-implemented from HTTPFlooder.cs/XXPFlooder.cs (stdlib Python, 10
  threads, Delay 0 -> 1 ms pause) and run against nginx 1.27 in labs/1091050.loic_http_flood and labs/1091052.loic_tcp_flood.
- Results: 1091050 attack 280 / attack-v2010 280 / benign 0; 1091051 attack 250 / attack-v2010 250 / benign 0; 1091052 attack 7 /
  attack-custom 0 / benign 0; 1091053 attack 5 / attack-custom 5 / benign 0 (and 0 on the HTTP-flood benign trace).
- Limits: the real LOIC's rate depends on its speed slider and the host; under 20 requests/s (1091050) or 50 connections/s
  (1091051) is missed. A custom TCP message aimed at a non-HTTP port is missed by both TCP rules (1091053 covers $HTTP_PORTS only).
  1091051 can also fire on a fast port scan crossing many $HTTP_PORTS ports in a second, or on a busy NAT gateway.

## How the attack works and how the rule detects it

### Rules 1091001, 1091002 and 1091003 - T1046 network service discovery (nmap scan and rsh attempts)

**Attack.** The attacker probes every TCP port of a host to learn which services listen: nmap's SYN scan sends one raw SYN per
port, closed ports answer with a reset and open ones with SYN/ACK. With the services known, the attacker tries the remote shell
(rsh) service, sending login requests that hope a host trust relationship lets a command run without a password.

**Signal.** Three signals on TCP. Closed ports answer each SYN with RST/ACK whose sequence number is 0 (RFC 9293 3.10.7.1), so the
scanner receives a burst of them: more than 30 in 3 s to one host (sid 1091001). nmap's raw SYN probes carry window 1024 and only
an MSS option (tcpip.cc), unlike any operating system's SYN: more than 20 in 2 s from one source (sid 1091002). An rsh request
comes from a source port 512-1023 to port 514 and carries NUL-terminated stderr port, local user, remote user and command
(rshd(8)): any such request (sid 1091003). They are distinctive because normal clients hit closed ports rarely, real stacks never
use window 1024, and rsh is a legacy cleartext service.

**Rule logic.** 1091001: `flow:stateless; flags:RA,CE; seq:0; detection_filter:track by_dst, count 30, seconds 3`. 1091002:
`flow:stateless; flags:S,CE; window:1024; detection_filter:track by_src, count 20, seconds 2`. 1091003: header `any 512:1023 ->
any 514`, `flow:to_server,established`, pcre on the packet for "[digits NUL] user NUL user NUL command NUL".

**Look-alikes.** A client retrying a closed port (3 resets in the benign trace) stays under 1091001. Resets that abort real
connections have a non-zero sequence number. A host behind NAT scanning legitimately (an inventory tool) would fire 1091001/1091002.
Legacy administration that still uses rsh fires 1091003.

**Evasions.** Slow scans (-T0/-T1) stay under the thresholds; -sT uses the OS stack (1091002 misses); a filtering firewall removes
the resets (1091001 misses); masscan/zmap use other windows; rsh over another port or ssh/telnet shells are not covered.

**Sources.**
- Attack: https://nmap.org/book/man-port-scanning-techniques.html — SYN scan, closed ports answer with RST
- Attack: https://github.com/nmap/nmap/blob/master/tcpip.cc — raw probes are built with window 1024 (scan_engine_raw.cc, nmap.h: MSS-only options)
- Attack: https://man.freebsd.org/cgi/man.cgi?query=rshd&sektion=8 — rsh request format and privileged source port
- Detection: https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1 — a CLOSED port answers <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET SCAN NMAP -sS window 1024 (sid 2009582, disabled), GPL MISC rsh rules for fixed user names

**References.**
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CAPEC: CAPEC-300 https://capec.mitre.org/data/definitions/300.html — Port Scanning
- CVE: none found — searched: cve.org (generic scanning exploits no vulnerability)

### Rules 1091010, 1091011, 1091012 and 1091013 - T1190 SQL injection against DVWA

**Attack.** DVWA's SQL Injection page builds "SELECT first_name, last_name FROM users WHERE user_id = '$id'" from the id parameter
and prints MySQL errors. The attacker closes the quote and appends boolean tests, UNION SELECT or error-forcing functions, by hand or
with sqlmap, to read the database.

**Signal.** HTTP requests whose normalized URI (1091010) or form body (1091011) contains SQL syntax: a quote, bracket or number
followed by AND/OR and a comparison, UNION SELECT, information_schema, SLEEP/BENCHMARK/EXTRACTVALUE/UPDATEXML/GTID_SUBSET/UUID_TO_BIN,
WAITFOR DELAY, CONCAT(0x, or a quote followed by a comment. sqlmap's default User-Agent "sqlmap/VERSION (https://sqlmap.org)"
(1091012). MySQL's "You have an error in your SQL syntax" in a reply body (1091013). Distinctive because ordinary parameters carry
values, not SQL operators after a closing quote, and production pages do not show database errors.

**Rule logic.** All `alert http`, `flow:to_server,established` (1091013: to_client). 1091010: `http_uri; pcre`; 1091011:
`http_client_body; pcre` with raw and percent-encoded spaces and quotes; 1091012: `http_header:field user-agent;
content:"sqlmap/",depth 7,nocase`; 1091013: `file_data; content:"You have an error in your SQL syntax"`. No thresholds.

**Look-alikes.** Legitimate id lookups and a search with the words union/select (benign trace) do not match. Text fields where users
type SQL (a database tutorial forum) would fire 1091010/1091011. Applications that leak SQL errors for their own bugs fire 1091013.

**Evasions.** Inline comments inside keywords, CHAR()/hex string building, JSON or multipart bodies, time-based-only probes, sqlmap
--random-agent or tamper scripts; HTTPS hides everything.

**Sources.**
- Attack: https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli/source/low.php — the injectable query and error output
- Attack: https://capec.mitre.org/data/definitions/66.html — SQL injection execution flow
- Attack: https://github.com/sqlmapproject/sqlmap/blob/master/lib/core/settings.py — DEFAULT_USER_AGENT
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET SCAN Sqlmap SQL Injection Scan (User-Agent), ET SCAN Possible SQLMAP Scan (UNION ALL SELECT NULL), ET WEB_SERVER SQL Errors in HTTP 200/500 Response

**References.**
- ATT&CK: T1190 https://attack.mitre.org/techniques/T1190/ — Exploit Public-Facing Application
- CAPEC: CAPEC-66 https://capec.mitre.org/data/definitions/66.html — SQL Injection
- CVE: none found — searched: cve.org (DVWA is deliberately vulnerable; no product CVE)

### Rules 1091020, 1091021, 1091022, 1091023 and 1091024 - T1210 web application attacks on DVWA (Selenium)

**Attack.** A browser automation framework drives a real browser through DVWA's vulnerable modules: it guesses the password of the
brute-force login, appends shell commands to the ping form, injects script into the name field and the guestbook, and points the
file-inclusion page at system files and PHP stream wrappers.

**Signal.** HTTP requests carrying the attack strings: markup with a script tag, on-event handler, javascript:, iframe or
document.cookie in the URI (1091020) or form body (1091021); a form value with a shell separator (; | && backtick $( newline)
followed by a shell command (1091022); two ../ steps, =/etc/passwd or a stream wrapper (php:// zip:// phar:// data:// expect://
file://) in the raw URI (1091023); and more than 10 URIs carrying password= from one source in 60 s (1091024). Distinctive because
ordinary form and URL values do not contain markup with handlers, chained shell commands, directory climbing or stream wrappers,
and a person logs in once.

**Rule logic.** All `alert http`, `flow:to_server,established`. 1091020: `http_uri; pcre`; 1091021: `http_client_body; pcre`;
1091022: `http_client_body; pcre` anchored on a form field; 1091023: `http_raw_uri; pcre` (raw so the normalizer cannot fold the
dots); 1091024: `http_uri; content:"password=",nocase; detection_filter:track by_src, count 10, seconds 60`.

**Look-alikes.** The benign Selenium session (one correct login, ip=127.0.0.1, name=Alice, a guestbook message with a comma,
page=include.php) is silent. Rich-text editors that post raw HTML, support forms where users paste shell snippets, and SSO flows that
put password= in URLs repeatedly would alert.

**Evasions.** HTML-entity or double encodings, payloads split across parameters, ${IFS} instead of spaces, newline-only
separators in other encodings, brute force slower than 10 guesses a minute or posted in a body, and HTTPS.

**Sources.**
- Attack: https://github.com/digininja/DVWA/tree/master/vulnerabilities — brute, exec, xss_r, xss_s and fi low.php sinks
- Attack: https://capec.mitre.org/data/definitions/63.html — cross-site scripting
- Attack: https://capec.mitre.org/data/definitions/88.html — OS command injection
- Attack: https://capec.mitre.org/data/definitions/126.html — path traversal
- Attack: https://capec.mitre.org/data/definitions/49.html — password brute forcing
- Detection: none found — searched: ET Open emerging-all.rules (XSS, command injection and traversal rules there are per application)

**References.**
- ATT&CK: T1210 https://attack.mitre.org/techniques/T1210/ — Exploitation of Remote Services; T1190 https://attack.mitre.org/techniques/T1190/ — Exploit Public-Facing Application; T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing
- CAPEC: CAPEC-63 https://capec.mitre.org/data/definitions/63.html — Cross-Site Scripting (XSS); CAPEC-88 https://capec.mitre.org/data/definitions/88.html — OS Command Injection; CAPEC-126 https://capec.mitre.org/data/definitions/126.html — Path Traversal; CAPEC-49 https://capec.mitre.org/data/definitions/49.html — Password Brute Forcing
- CVE: none found — searched: cve.org (DVWA is deliberately vulnerable; no product CVE)

### Rules 1091030, 1091031, 1091032 and 1091033 - T1203 botnet (Ares RAT command and control)

**Attack.** Ares is a Python remote-access tool. The agent on the compromised host polls the Ares web server for commands (2016:
GET /api/pop?botid=..&sysinfo=..; 2017: POST /api/USER_MACDECIMAL/hello with JSON), runs them, and posts the output and stolen files
(screenshots, uploads) back to /api/report and /api/upload (2017: under /api/ID/).

**Signal.** HTTP on the C2 port (8080 by default). Every server reply carries "Server: Ares" (both versions, 1091030). The 2016
beacon URI /api/pop?botid=..&sysinfo= (1091031). The 2017 beacon POST /api/ONE_SEGMENT/hello with a JSON "platform" key (1091032).
Result and file posts to /api/[ID/]report|upload whose body has botid=/output= form fields or a multipart part named "uploaded"
(1091033). Distinctive because no common server names itself Ares and these exact paths with these field names are Ares's protocol.

**Rule logic.** All `alert http`. 1091030: `flow:to_client,established; http_header:field server; content:"Ares",depth 4;
isdataat:!1,relative`. 1091031: `http_method GET; http_uri; content:"/api/pop?botid=",depth 15; content:"&sysinfo=",distance 0`.
1091032: `http_method POST; http_uri pcre ^/api/[^/?]+/hello$; http_client_body content "platform" in quotes`. 1091033: `http_method
POST; http_uri pcre ^/api/([^/?]+/)?(report|upload)$; http_client_body pcre (^|&)(botid|output)= or name="uploaded"`. No thresholds.

**Look-alikes.** A build worker polling a job-queue API (GET /api/pop?queue=.., JSON /api/report, multipart /api/upload with part
"file", POST /api/v1/agents/ID/hello) is silent. An unrelated application that really names its server "Ares" would fire 1091030.

**Evasions.** HTTPS C2, a reverse proxy or gunicorn that rewrites the Server header, edited paths or field names, a different port
outside http_inspect's reach (the wizard still detects HTTP), and the 2016 keylogger output (it travels through /api/report, which
1091033 covers, but was not exercised).

**Sources.**
- Attack: https://github.com/sweetsoftware/Ares/tree/65503b38406ed2b85b030a5421b2aa2feb64afc1 — 2016 agent (pop/report/upload, keylogger and screenshot modules) and CherryPy server (Server: Ares)
- Attack: https://github.com/sweetsoftware/Ares/tree/886afe27daac7ef5d1b269eb6dc93b639b6cd2cd — 2017 agent (hello/report/upload) and Flask server (after_request Server: Ares)
- Detection: none found — searched: ET Open emerging-all.rules (its "Ares" rules are for the Ares Galaxy P2P client)

**References.**
- ATT&CK: T1203 https://attack.mitre.org/techniques/T1203/ — Exploitation for Client Execution; T1071.001 https://attack.mitre.org/techniques/T1071/001/ — Application Layer Protocol: Web Protocols
- CAPEC: none found — searched: fetch_intel.py T1203 --capec (no CAPEC pattern maps to T1203), capec.mitre.org
- CVE: none found — searched: cve.org (Ares exploits no vulnerability)

### Rules 1091050, 1091051, 1091052 and 1091053 - T1498.001 direct network flood (LOIC HTTP and TCP)

**Attack.** LOIC floods a server from many threads. HTTP mode opens a new TCP connection for every GET (built by RandomHttpHeader:
Host, a random Firefox 36-46 User-Agent and Accept: */* in 2016 builds; Host and an MSIE 6.0 User-Agent in older ones), reads at most
128 bytes and reconnects. TCP mode connects and sends a message (default "U dun goofed") over and over on each connection.

**Signal.** HTTP mode: requests whose whole header block is LOIC's, more than 20 per second from one source (1091050), and more than
50 SYN per second from one source to a web port (1091051). TCP mode: the default message on more than 3 connections or chunks in 5 s
from one source (1091052), and connections to a web port whose first data segment is not an HTTP request line, more than 5 in 10 s
from one source (1091053). Distinctive because browsers send complete header sets and reuse connections, nobody sends "U dun goofed",
and every HTTP client opens with a request line (RFC 9112).

**Rule logic.** 1091050: `alert tcp ... $HTTP_PORTS; flow:to_server,established; http_method GET; http_raw_header; content
"User-Agent: Mozilla/"; pcre ^Host..User-Agent..(Firefox..Accept */*|MSIE 6.0)(Accept-Encoding)?$; service:http;
detection_filter by_src 20/1 s`. 1091051: `flow:stateless; flags:S,CE; detection_filter by_src 50/1 s`. 1091052:
`flow:to_server,established; content:"U dun goofed"; detection_filter by_src 3/5 s`. 1091053: `flow:to_server,established,no_stream;
dsize:>0; content:!"|16 03|",depth 2; pcre:!"^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE|PRI) ";
detection_filter by_src 5/10 s`.

**Look-alikes.** Browser page loads, curl (Host, curl User-Agent, Accept */* only: not a browser UA), python-requests, POSTs whose
small body travels in its own segment: all silent in the benign traces. A fast port scan or a busy NAT gateway can cross 1091051.
$HTTP_PORTS includes TLS ports (4343, 8243, 9443, 34443): 1091053 skips first segments that start with a TLS record header (16 03), but
another non-HTTP protocol spoken to a web port on many connections still crosses it.

**Evasions.** A slower flood, a forged complete browser header set, a custom TCP message (1091052 misses; 1091053 catches it on web
ports only), floods to non-web ports, and many sources (each under the per-source thresholds).

**Sources.**
- Attack: https://github.com/NewEraCracker/LOIC/blob/master/src/HTTPFlooder.cs — HTTP flood loop (one request per connection)
- Attack: https://github.com/NewEraCracker/LOIC/blob/master/src/Functions.cs — RandomHttpHeader and RandomUserAgent
- Attack: https://github.com/NewEraCracker/LOIC/blob/master/src/XXPFlooder.cs — TCP/UDP flood loop; frmMain.Designer.cs default message
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET DOS Terse HTTP GET Likely LOIC (sid 2019346) and LOIC default-string rules (desudesudesu, hihihi)
- Detection: https://www.rfc-editor.org/rfc/rfc9112#section-3 — an HTTP/1.1 request starts with a request line

**References.**
- ATT&CK: T1498.001 https://attack.mitre.org/techniques/T1498/001/ — Network Denial of Service: Direct Network Flood
- CAPEC: CAPEC-488 https://capec.mitre.org/data/definitions/488.html — HTTP Flood; CAPEC-482 https://capec.mitre.org/data/definitions/482.html — TCP Flood
- CVE: none found — searched: cve.org (a flood exploits no vulnerability)

## Lab traces (lab/snort/traces/, all cyberlab lab captures, each < 1 MB)

| lab / trace | frames | bytes | sha256 (first 16) |
|---|---|---|---|
| 1091001.network_service_discovery / attack.pcap | 2234 | 167274 | 9f6c72b68a191211 |
| 1091001.network_service_discovery / benign.pcap | 127 | 14026 | 6738a667fd61f907 |
| 1091010.dvwa_sqli / attack-manual.pcap | 54 | 31249 | 0fb7f3d2a0216f2c |
| 1091010.dvwa_sqli / attack.pcap | 566 | 396484 | b7b3e587a6b83fad |
| 1091010.dvwa_sqli / benign.pcap | 66 | 46833 | 3ecd0fba4a3781ec |
| 1091020.dvwa_web_attacks / attack-brute.pcap | 200 | 142859 | 656104d80965c2b1 |
| 1091020.dvwa_web_attacks / attack-cmdi.pcap | 123 | 71849 | 078606df93d95f44 |
| 1091020.dvwa_web_attacks / attack-lfi.pcap | 109 | 63262 | 132d10420081b2e5 |
| 1091020.dvwa_web_attacks / attack-xss.pcap | 130 | 83176 | facc22d1b8c5eed5 |
| 1091020.dvwa_web_attacks / benign.pcap | 135 | 92844 | 54fa5a6f7207d892 |
| 1091030.ares_c2 / attack.pcap | 303 | 41708 | 3c08cfbedb289528 |
| 1091030.ares_c2 / benign.pcap | 440 | 44811 | fe67691849e86531 |
| 1091030.ares_c2-v2017 / attack.pcap | 1106 | 119947 | 02b66e8f44c6c0c9 |
| 1091030.ares_c2-v2017 / benign.pcap | 438 | 44647 | 4598f9767ce5f963 |
| 1091050.loic_http_flood / attack.pcap | 2400 | 302994 | 911c6b7e93ab629a |
| 1091050.loic_http_flood / attack-v2010.pcap | 2400 | 293424 | 16e24f3a8695bf3a |
| 1091050.loic_http_flood / benign.pcap | 196 | 28430 | 1171b7b75342fd4c |
| 1091052.loic_tcp_flood / attack-custom.pcap | 2320 | 229514 | 89a4382015c7a962 |
| 1091052.loic_tcp_flood / attack.pcap | 2320 | 211514 | 059e75336bb5ee8e |
| 1091052.loic_tcp_flood / benign.pcap | 254 | 33690 | 2b2c802b33e1cffc |

Full hashes: lab/snort/traces/SHA256SUMS. Provenance sidecars (<trace>.provenance.json), cyberlab verify.json and trace documents
(<trace>.md) are next to each pcap; the lab definitions (mission.md, mechanism.md, expect.json, docker-compose.yml, generator and
victim files) are in lab/snort/labs/<lab>/.

## Cross-fire (all 20 rules loaded, every trace)

Every benign trace: 0 alerts from any rule. Attack traces fire only their own technique's rules, except the sqlmap run, which also
fires 1091020 (1) and 1091023 (1): sqlmap's heuristic check sends an XSS/traversal test string. Raw output:
lab/snort/test-results/crossfire.txt.

## Commands (lg-remote)

    S=~/workspace/montimage-projects/security-rule-generator-attack-us26/skills/snort-rule-generator/scripts
    CL=~/experiments/attack-us26-rulegen/snort/cyberlab/skills/cyberlab/scripts; R=~/experiments/attack-us26-rulegen/snort/repo
    $S/snort.sh info; $S/snort.sh next-sid --repo $R --check 1091001
    $CL/cyberlab check $R/labs/<lab>; $CL/cyberlab run $R/labs/<lab> <mode>; $CL/cyberlab verify $R/labs/<lab>; $CL/cyberlab doc $R/labs/<lab>
    $S/snort.sh probe <pcap> http_inspect stream_tcp wizard binder
    $S/test_rule.sh --rule $R/rules/<sid>.<name>.rules --sid <sid> --attack <pcap>... --benign <pcap>... --evidence <work>/evidence/<sid>-iter-final
    $S/register_test.sh --repo $R --sid <sid> --name <sid>.<name> --lab $R/labs/<lab> [--variant v2017]; $S/regression.sh --repo $R
    $S/check_attack_signal.py --report rulegen/snort.md --rule rules/<each>.rules
    lab/snort/run_tests.sh reruns lint, test_rule.sh and the cross-fire replay from this bundle.

## Unattended questions (recommended answer taken)

1. Rules repo: the shared remote copy or a scratch repo? → **Scratch repo** in the work dir (other agents write in the shared copy).
2. Traces: cyberlab lab captures or crafted? → **Lab captures** for every rule (all rules depend on rate, framing or a real server).
3. T1046 "Remote Shell attempts": rsh, rlogin, ssh or telnet? → **rsh (TCP 514)**, the service literally named remote shell.
4. T1210 "Web application attack" on DVWA: which modules? → **brute force, command injection, reflected and stored XSS, file
   inclusion** (SQLi belongs to the T1190 capture); attacks driven through Selenium + Chromium as the tool line says.
5. T1203 Ares: which version? → **both** the 2016 (keylogger/screenshot era) and the 2017 rewrite, real code.
6. T1498.001 LOIC: run the .NET GUI or re-implement? → **Re-implement** the flood loops from source (no headless LOIC); rates UNTESTED
   against the real tool.
7. Thresholds: per source for floods and scans, none for single-request web attacks and C2 markers. Accepted as proposed.
8. Open a PR or comment on the issue? → **No** (unattended; files left uncommitted in the repo).

## Uncertainty

- No rule was replayed on the dataset (by design). Detection on the dataset captures, which come from CSE-CIC-IDS2018 and may use other
  tool versions, ports, rates or TLS, is UNTESTED.
- LOIC traffic is a re-implementation; window/rate claims for 1091050-1091053 are therefore lab-real (real TCP stacks) but not
  LOIC-real. Ares and the scanners are the real tools with the listed configuration changes.
- Thresholds were chosen from the tools' sources and the lab benign traces, not from a large benign corpus; the paper's FP benchmark
  (CSE-CIC-IDS2018 benign days) may show false positives for 1091010/1091011/1091020/1091021 (free-text fields), 1091051 (NAT, scans)
  and 1091013 (applications leaking SQL errors).
- Cyberlab isolation is Docker-level (runc), not a VM. Built lab images are kept on lg-remote for reruns (cyberlab status lists them).

## Summary

```json
{
 "engine": "Snort 3.7.3.0",
 "rules_written": 20,
 "techniques": {"T1046": [1091001, 1091002, 1091003], "T1190": [1091010, 1091011, 1091012, 1091013],
                "T1210": [1091020, 1091021, 1091022, 1091023, 1091024], "T1203": [1091030, 1091031, 1091032, 1091033],
                "T1498.001": [1091050, 1091051, 1091052, 1091053]},
 "skipped": [],
 "lab_results": "test_rule.sh RESULT PASS for all 20; every benign trace 0 alerts from all rules",
 "registered_tests": 14,
 "regression": "0 failing of 14"
}
```
