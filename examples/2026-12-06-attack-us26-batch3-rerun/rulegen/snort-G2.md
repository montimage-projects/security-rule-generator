# snort-G2 — US26 batch-3 re-run, group G2 (email and web delivery): PARTIAL — lab gates PASS ×8, 8 of 8 captures with rules

Writer snort-G2, blind, unattended. 15 Snort 3 rules in 8 files (examples/2026-12-06-attack-us26-batch3-rerun/rules/), sids 1093450–1093487 (range 1093450–1093519). Every rule alerts on its lab attack trace and stays at 0 on the 2 G2 benign traces and on the 12-scenario default benign set it is attached to; the policy rules' base rate on the `http-exe-download` look-alike is reported.

Dataset labelling: unknown — only the capture metadata lines were given; the dataset paper and documentation were not opened (fairness rule) → packet signatures, one alert per attack act.

## Engine and status

- Engine: Snort 3.7.3.0, image `snort-rule-generator/snort:3.7.3.0` (id 7a0cabd7a93c), via `$SRG/skills/snort-rule-generator/scripts/snort.sh` and `test_rule.sh` (checksum mode none, default) on the DGX (`dgx-spark-remote`, `. ~/experiments/attack-us26-b3r/bin/env.sh`, SRG = srg-attack-us26-b3r, the re-run branch).
- Skill: improved `skills/snort-rule-generator` 1.10.0 of this worktree (Strength/Constants header lines, look-alike scenarios, multi-sid `test_rule.sh`, container labels and cap).
- Work dir: `~/experiments/attack-us26-b3r/rulegen/snort-G2/` (rules copy, `evidence/<file>-iter<n>/`, `evidence/<file>-profiles/`, `labs/attack-us26-b3r-snort-g2-shadyantra/`).
- Containers: `SRG_DOCKER_LABEL=attack-us26-b3r-snort-g2=1`, `SRG_MAX_CONTAINERS=3`; the cyberlab lab's 3 containers carry the same label (added to its compose file).
- Status: lab gates `RESULT PASS` for all 8 files (`test_rule.sh`), capture profiles PASS, `check_attack_signal.py --require-strength` RESULT PASS. Skill status PARTIAL, not COMPLETE: Step 7 (`tests/` registration, regression) was skipped (no git), and the VRFY/EXPN variant of T1589.002 has no trace and no rule.
- Skill work files: the brief, `research.md` and `questions.md` of the skill were folded into this report (design choices taken unattended are the ones recorded here). The attached/excluded decision per scenario was made before the first run (no rule is of a class the lab-traffic table excludes) but was not written to a file before it; it is recorded here.

## Fairness statement

- **Given:** the 8 G2 metadata lines of the task (group, capture, tactic, technique, sub, origin, attack, protocol, tool).
- **Looked at:** the improved skill and its references; the G2 lab README (`lab/shared/G2/README.md`) and `G2-MANIFEST.tsv`; the G2 lab traces (tshark stream dumps of the SMTP/HTTP sessions) and their verify/provenance files; the look-alike trace `http-exe-download.pcap` (its HTTP stream, to see the benign download shape — viewed before the double-extension rule was written; the extension lists come from T1036.007 and ET sid 2035030, not from it); public sources fetched in this run (listed per rule); the benign-noise and batch-2 lab traces only through `test_rule.sh`.
- **Not touched:** anything under `~/datasets/`; any US26 or CSE-CIC-IDS2018 pcap/CSV; the paper's per-technique results; every earlier batch-3 rule, report or result (`examples/2026-12-06-attack-us26-batch3/{rules,mmt-rules,rules-suricata,rulegen,evidence,report.md}`, `examples/2026-12-06-engine-limits-us26/`, the plugin generator's us26-batch3 use cases); GitHub issues; other writers' work dirs (`rulegen/snort-G1` on the DGX) and rule files. A directory listing of the shared `rules/` folder showed other writers' file names; none was opened. No git command was run.

## Lab method and provenance

- **G2 lab traces** (unchanged from batch 3): `~/experiments/attack-us26-b3/traces/{smtp-delivery,http-delivery}/<mode>.pcap`, cyberlab lab captures (real Postfix 3.7.11 + swaks; real Apache 2.4.71 + curl; email-enum, the drive-by and web-shell modes are documented reimplementations), each with `<mode>.provenance.json` and a `verify.json` that `test_rule.sh` checked (`PASS provenance ... lab capture, sha256 ... cyberlab verify N check(s) ok`). SHA256 in `G2-MANIFEST.tsv`.
- **Default benign set (12):** 8 `benign-noise` scenarios from the batch-2 cyberlab lab (`~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/`, used from the lab's `out/` because only that copy has the `verify.json` `test_rule.sh` requires; sha256 identical to `traces/benign-noise/`) and the 4 look-alikes of the improved cyberlab (`~/experiments/attack-us26-b3r/traces/benign-lookalikes/`). No rule is an RDP, DNS, SMB, scan or TLS rule, so no scenario is excluded by the lab-traffic table; `http-exe-download` gates every rule except the `policy; class file-download-policy` rules, where it runs as `--extra` and its count is the base rate. No rule uses `$HOME_NET`/`$EXTERNAL_NET`.
- **Extra negatives (`--extra`, never gating):** every other G2 attack trace, and batch 2's real traces `samba-ad/benign`, `forced-auth/benign`, `loic/http`, `loic/benign`.
- **New trace generated in this run:** `lab/snort/G2/shadyantra.pcap` (+ `benign.pcap`, provenance, `verify.json`, `SHA256SUMS`, the lab's compose, client and `payloads/shadyantra.jsonl`): cyberlab template `http-payloads` (nginx 1.27-alpine victim, stdlib Python client), lab `attack-us26-b3r-snort-g2-shadyantra`, 3 containers, isolation check PASS, verify PASS (2 requests for `/shadyantra/exploitselector.php`). Kind: **reimplementation** of the landing request of the Shadyantra exploit kit — the request path comes from the kit's README (beetlestance/Exploit-Kit---Shadyantra @c1f0838, README line 21); the kit itself (PHP + MySQL) was not run. The victim answers 200 to every path and serves nothing. sha256 c61e23e269f2… (shadyantra.pcap), 51093da384cc… (benign.pcap). The template pins no subnet, so the lab used Docker's 172.27.0.0/16 (generator .2, victim .1).

## Per-technique results

Attack = alerts on the capture's lab attack trace; benign = alerts on benign-mail + benign-browse + the 12-scenario default set (gating ones); look-alike = `http-exe-download`.

| Capture | Rule ids | Strength | Attack trace (alerts) | Benign: G2 benign ×2 | Default set ×12 | Other G2 attacks (extra) | Gate |
|---|---|---|---|---|---|---|---|
| T1534-Internal_Spear-phishing-SMTP | 1093450 | heuristic | internal-phish: 1 | 0, 0 | 0 on all 12 | 0 | PASS |
| T1566.001-Phishing-SMTP | 1093455, 1093456 | policy; class file-download-policy | phish-attachment: 1, 1 | 0, 0 | 0 on 11 gating; http-exe-download --extra 0, 0 | 0 | PASS |
| T1566.002-Phishing | 1093460 | heuristic; class file-download-policy | phish-link-download: 1 | 0, 0 | 0 on all 12 (http-exe-download gating) | 0 | PASS |
| T1589.002-Gather_Victim_Identity_Information-SMTP | 1093465, 1093466 | threshold | email-enum: 2, 6 | 0, 0 | 0 on all 12 | 0 (email-bomb 0) | PASS |
| T1667-Email_Bombing-TCP | 1093470 | threshold | email-bomb: 70 | 0, 0 | 0 on all 12 | 0 (email-enum 0) | PASS |
| T1189-Drive-by_Compromise-HTTP1 | 1093475; 1093476 | policy; class file-download-policy; 1093476 signature | driveby-html-compiler: 1 (1093475); shadyantra: 2 (1093476) | 0, 0 (+ shadyantra-lab benign 0) | 0 on 11 gating; http-exe-download --extra 0, 0 | 0 | PASS |
| T1189-Drive-by_Compromise-HTTP2 | 1093480; 1093481; 1093482 | heuristic; policy; signature (all class file-download-policy except 1093482) | driveby-exe-download: 1, 1; shadyantra: 2 (1093482) | 0, 0 (+ shadyantra-lab benign 0) | 0 on 11 gating; http-exe-download --extra: 1093480 0, **1093481 2**, 1093482 0 | phish-link-download: 1093481 1 (expected: same exe download) | PASS |
| T1505.003-Server_Software_Component-HTTP | 1093485, 1093486, 1093487 | heuristic | webshell: 2, 1, 2 | 0, 0 | 0 on all 12 | 0 | PASS |

Batch-2 real traces (samba-ad benign, forced-auth benign, loic http, loic benign): 0 alerts for every sid.

No-rule captures: none. Every capture has a cleartext network signal in the lab and in a cited source.

## Rules by strength

| Rule | Strength | Class | Look-alike scenarios | Look-alike estimate |
|---|---|---|---|---|
| 1093476 | signature | — | — (signature rule; http-exe-download 0 as --extra in its file run) | — |
| 1093482 | signature | — | — (http-exe-download 0 as --extra in its file run) | — |
| 1093450 | heuristic | — | none in its class; all 12 default scenarios --benign, 0 alerts | Internal mail that links to a login page on a bare IP address: admins sending device or appliance links (printer, NAS, router web UI at http://10.x.y.z/login). Rare in user-to-user mail, a few per month in an IT-heavy organisation. |
| 1093460 | heuristic | file-download-policy | http-exe-download 0 alerts (--benign) | Downloads whose file name really carries two extensions with the second executable (report.pdf.exe is almost never benign; "setup.zip.exe" self-extractors exist but zip is not in the list). Expected near zero per day. |
| 1093480 | heuristic | file-download-policy | http-exe-download 0 alerts (--extra in the file run because policy sid 1093481 shares the file; 0 also as --benign in a single-sid run whose only FAIL was the shape check) | Software download pages that auto-start the download with a meta refresh to the .exe ("your download will begin shortly", SourceForge-style mirrors): a few per user per month in an enterprise; the http-exe-download scenario uses a click link and is not matched. |
| 1093485 | heuristic | — | none in its class; 12 scenarios --benign, 0 | Web applications with a parameter literally named cmd whose value is id or whoami (admin consoles, CTF sites): very rare. |
| 1093486 | heuristic | — | none in its class; 12 scenarios --benign, 0 | Same as 1093485 for POST bodies: very rare. |
| 1093487 | heuristic | — | none in its class; 12 scenarios --benign, 0 | Pages that show id(1) output: man pages, tutorials, CI logs served over HTTP. A handful per month on a developer network, zero on most. |
| 1093465 | threshold | — | none in its class; 12 scenarios --benign, 0 | A mail client or relay that keeps 4+ bounced recipients in a minute (mailing-list sends to stale addresses, newsletter tools): a few per day on a busy relay, rare from workstations. |
| 1093466 | threshold | — | none in its class; 12 scenarios --benign, 0 | SMTP clients that RSET more than 4 times a minute: monitoring probes and some bulk senders that reuse a session; rare. |
| 1093470 | threshold | — | none in its class; 12 scenarios --benign, 0 | One host submitting more than 30 messages in 10 s: an internal relay, a smarthost or a bulk mailer flushing its queue. Several bursts a day on a relay; scope the rule to client subnets in deployment. |
| 1093455 | policy | file-download-policy | http-exe-download 0 alerts (--extra, base rate 0: no macro document in it) | — |
| 1093456 | policy | file-download-policy | http-exe-download 0 alerts (--extra, base rate 0) | — |
| 1093475 | policy | file-download-policy | http-exe-download 0 alerts (--extra, base rate 0: no HTA) | — |
| 1093481 | policy | file-download-policy | http-exe-download 2 alerts (--extra, base rate: both executable downloads of the scenario) | — |

## How the attack works and how the rule detects it

### Rule 1093450 — T1534 internal spearphishing (SMTP)

**Attack.** An adversary who already controls one internal mailbox sends a lure from it to a colleague through the organisation's own mail server. The message pretends to come from IT and links to a credential-harvest page that mimics a login interface, so the victim types their password into the adversary's page. In the lab, mallory@lab.test sends alice@lab.test "verify your mailbox now" with http://198.51.100.20/owa/login.

**Signal.** SMTP, client to server on 25/587, the message text after DATA: an http(s) URL whose host is a bare IPv4 literal and whose path names a login page (login, logon, signin, owa, verify, password). It is distinctive because ordinary mail links to services by host name, while a credential-harvest page parked on a raw IP is a phishing-kit shape (ATT&CK T1566.002 notes integer and hexadecimal hostname tricks). The rule cannot see that sender and recipient are both internal unless HOME_NET is set; it is written port-based so it also covers inbound mail.

**Rule logic.** `alert tcp any any -> any [25,587]`, `flow:to_server,established`, `content:"http",nocase` as the fast pattern, then a PCRE for `https?://<a.b.c.d>[:port]/<path with login|logon|signin|owa|verify|password>`. One alert per message.

**Look-alikes.** Admin mail that links to a device web UI on a private IP with a login path (printers, NAS, routers). The rule does not tell those apart; benign-mail (an ordinary internal message without links) and all 12 default scenarios gave 0 alerts.

**Evasions.** A host name instead of an IP (a look-alike or compromised domain), a URL shortener, HTML-entity or quoted-printable encoding of the URL, a path without those words, STARTTLS (encrypted SMTP), or a link sent through a chat app (Teams) instead of mail. The rule misses all of these.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1534/ — internal spearphishing from a compromised account, links to sites that mimic login interfaces.
- Attack: https://attack.mitre.org/techniques/T1566/002/ — spearphishing link; obfuscated URL hostnames (integer or hexadecimal formats).
- Detection: none found — searched: ET Open emerging-info, emerging-policy and emerging-attack_response (snort-2.9.0) for SMTP rules on IP-literal login links; ATT&CK T1534 detection (DET0054 is host and mail-log based).

**References.**
- ATT&CK: T1534 https://attack.mitre.org/techniques/T1534/ — Internal Spearphishing; T1566.002 https://attack.mitre.org/techniques/T1566/002/ — Phishing: Spearphishing Link
- CAPEC: CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: ATT&CK T1534 page (social engineering, no vulnerability)

### Rules 1093455 and 1093456 — T1566.001 phishing attachment (SMTP)

**Attack.** The adversary emails the victim a malicious Office document as a MIME attachment, with a pretext (an overdue invoice) to make the user open it; when the user enables content, the document's VBA macros run the payload. In the lab, billing@supplier-invoices.test sends alice@lab.test invoice-884213.docm, declared as application/vnd.ms-word.document.macroEnabled.12 (inert, no VBA).

**Signal.** SMTP, client to server on 25/587, the MIME part headers of the message: rule 1093455 matches a Content-Type of a macro-enabled Office type (application/vnd.ms-word.document.macroEnabled.12 and its Excel and PowerPoint siblings), rule 1093456 a name= or filename= ending in .docm, .xlsm or .pptm. These media types and extensions are registered at IANA only for documents that carry macros, so the header says "this attachment can run code"; ordinary business mail uses the macro-free .docx/.xlsx types.

**Rule logic.** Both `alert tcp any any -> any [25,587]`, `flow:to_server,established`. 1093455: `content:"macroEnabled.12",nocase,fast_pattern` + PCRE `Content-Type\s*:\s*application/vnd\.ms-[a-z]+\.[a-z.]*macroEnabled\.12`. 1093456: `content:"name",nocase` + PCRE `name\s*=\s*"?[^"\r\n;]*\.(docm|xlsm|pptm)"?` (the `;` written as \x3b in the rule). Raw reassembled payload (`pkt_data`): `snort.sh buffers smtp` lists only `file_data`, `vba_data` and `js_data` (no MIME header buffer); whether `file_data` also carries the part headers was not tested.

**Look-alikes.** Legitimate macro workbooks mailed between colleagues (finance, engineering). The rules do not tell them apart: they are policy rules for "a macro-enabled Office document entered by mail". benign-mail and the 11 gating scenarios gave 0; the http-exe-download look-alike gave 0 (no macro document).

**Evasions.** Old binary formats (.doc/.xls with macros, application/msword), a macro document inside a zip/ISO, a renamed extension with application/octet-stream, MIME header folding or RFC 2231 encoded filenames, STARTTLS. Snort's `smtp::vba_data` buffer could key on decompressed VBA itself, but the lab's inert attachment has none, so it was not used.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/001/ — spearphishing attachment with Office documents relying on user execution.
- Attack: https://www.iana.org/assignments/media-types/media-types.txt — the registered macroEnabled.12 media types (lines 1337, 1348, 1364).
- Detection: none found — searched: ET Open emerging-policy and emerging-info (snort-2.9.0) for SMTP macro-enabled attachment rules.

**References.**
- ATT&CK: T1566.001 https://attack.mitre.org/techniques/T1566/001/ — Phishing: Spearphishing Attachment
- CAPEC: CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: ATT&CK T1566.001 page (user execution, no vulnerability)

### Rule 1093460 — T1566.002 phishing link download (HTTP)

**Attack.** (Protocol column is `-`; the capture is taken to hold the HTTP fetch of the linked payload, and the rule targets that; the mail carrying the link and the Metasploit session that follows are not covered.) A spearphishing email (SEToolkit-style) links the victim to an attacker page — a cloned document portal — whose "Download invoice.pdf" link fetches invoice.pdf.exe; Windows hides the known .exe extension, so the user sees invoice.pdf and runs an executable that opens a session for the attacker (Metasploit).

**Signal.** HTTP, client to server, the request URI: a file name with a document or image extension (txt, doc, docx, xls, xlsx, ppt, pptx, pdf, rtf, jpg, jpeg, png, gif) directly followed by an executable one (exe, scr, lnk, hta, pif, vbs) at the end of the path or before the query. ATT&CK T1036.007 describes exactly this masquerade; benign software names an executable once (the look-alike's AppSetup-2.4.1.exe is not matched because "1" is not a document extension).

**Rule logic.** `alert http any any -> any any`, `flow:to_server,established`, `http_uri; content:".",fast_pattern`, PCRE `\.(?:txt|docx?|xlsx?|pptx?|pdf|rtf|jpe?g|png|gif)\.(?:exe|scr|lnk|hta|pif|vbs)(?:$|\?)`i.

**Look-alikes.** Self-extracting archives named like data.zip.exe (zip not in the first list), image.jpg.exe screensavers; http-exe-download gave 0 alerts as a gating benign, as did benign-browse and the other 11 scenarios.

**Evasions.** A single executable extension (setup.exe), Unicode right-to-left override in the name, a Content-Disposition filename that differs from the URI (the rule reads only the URI), a zipped payload, HTTPS. The cloned-login-page step is not detected.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/002/ — spearphishing link leading to download of executables.
- Attack: https://attack.mitre.org/techniques/T1036/007/ — double file extension masquerading; first extensions .txt/.doc/.jpg/.gif, second .exe/.lnk/.hta/.scr.
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/rules/emerging-info.rules — ET INFO "Double Extension EXE/VBS/PIF File Downloaded from Discord" (sids 2035030, 2035028, 2035029; lines 2035–2039) with the same first-extension list.

**References.**
- ATT&CK: T1566.002 https://attack.mitre.org/techniques/T1566/002/ — Phishing: Spearphishing Link; T1036.007 https://attack.mitre.org/techniques/T1036/007/ — Masquerading: Double File Extension
- CAPEC: CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: ATT&CK T1566.002 page

### Rules 1093465 and 1093466 — T1589.002 email address enumeration (SMTP)

**Attack.** The adversary connects to the victim's mail server and tests candidate addresses: VRFY/EXPN when allowed, otherwise MAIL FROM + RCPT TO for each name followed by RSET, as Metasploit's smtp_enum does (theHarvester collects candidates, bulk email verifiers validate them). A 250 reply confirms a mailbox, a 550 reply rejects it, and no message is ever sent. In the lab one session probes 10 names: 5×250, 5×550, 10 RSET, no DATA.

**Signal.** SMTP on 25/587. 1093465: server to client, replies that start with reply code 550 (RFC 5321: mailbox unavailable), more than 3 to one client in 60 s. 1093466: client to server, the RSET command at line start, more than 4 from one client in 60 s. Distinctive because a normal sender sees at most one or two rejected recipients and almost never resets a transaction repeatedly, while an enumerator gets a 550 per wrong guess and resets after every probe.

**Rule logic.** 1093465: `alert tcp any [25,587] -> any any`, `flow:to_client,established`, `content:"550",depth 3`, `detection_filter:track by_dst, count 3, seconds 60` (alerts from the 4th rejection: 2 on the lab trace). 1093466: `flow:to_server,established`, `content:"RSET",nocase` + PCRE `(?:^|\n)RSET\r?\n`, `detection_filter:track by_src, count 8, seconds 60`: Snort 3.7.3 evaluates each client SMTP command twice (measured: with count 4 the first alert came on the 3rd RSET; `only_stream` gave the same, `no_stream` none), so count 8 = alerts from the 5th RSET (6 alerts for 10 RSET; first alert at the 5th RSET, frame 52).

**Look-alikes.** Bulk mail to stale lists (many 550s), and SMTP monitoring probes that RSET. benign-mail, email-bomb and all scenarios gave 0. The 550 text is not matched, only the RFC code, so the rule is not tied to Postfix's "User unknown in local recipient table".

**Evasions.** VRFY/EXPN enumeration (no RSET, and 252/550 replies only if the server answers them; not covered — the lab has no VRFY trace), slow probing under the windows, one probe per connection without RSET (1093465 still counts the 550s per client), servers that accept every RCPT (catch-all) and bounce later, STARTTLS.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1589/002/ — gathering email addresses, including active probing of services.
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/auxiliary/scanner/smtp/smtp_enum.rb — VRFY, then EXPN, then MAIL FROM/RCPT TO with RSET after each probe (lines 99–120, 203).
- Detection: https://attack.mitre.org/techniques/T1589/002/ — DET0814 AN1946: iterative requests from a single source.

**References.**
- ATT&CK: T1589.002 https://attack.mitre.org/techniques/T1589/002/ — Gather Victim Identity Information: Email Addresses
- CAPEC: none found — searched: fetch_intel.py T1589.002 --capec (only the Pretexting pattern via parent T1589 is mapped, and it does not describe SMTP probing)
- CVE: none found — searched: ATT&CK T1589.002 page (protocol behaviour, no vulnerability)

### Rule 1093470 — T1667 email bombing (SMTP over TCP)

**Attack.** The adversary floods one mailbox with hundreds of messages in quick succession to bury legitimate mail (often before a fake help-desk call). In the lab swaks sends 100 messages to alice@lab.test in 4.5 s, one SMTP session per message. The capture's protocol column says TCP; SMTP is what runs on it, so the rule targets SMTP on TCP 25/587 (assumption stated).

**Signal.** SMTP, client to server, the DATA command that starts each message body, more than 30 from one client in 10 s. Even a busy client rarely submits three messages a second, and recipient probing (T1589.002) never sends DATA, so the enumeration trace stays silent.

**Rule logic.** `alert tcp any any -> any [25,587]`, `flow:to_server,established`, `content:"DATA",nocase` + PCRE `(?:^|\n)DATA\r?\n`, `detection_filter:track by_src, count 60, seconds 10`: each client DATA command is evaluated twice by Snort 3.7.3 (measured: count 30 alerted from the 16th DATA), so count 60 = alerts from the 31st DATA in 10 s. 70 alerts on the lab trace, the first on the 31st DATA.

**Look-alikes.** Internal relays, smarthosts and bulk mailers flushing a queue; the rule does not tell them apart (threshold rule). benign-mail, email-enum and all scenarios gave 0.

**Evasions.** A distributed flood (newsletter sign-up bombing: each list server sends a few messages), a rate under 3/s, BDAT/CHUNKING instead of DATA, STARTTLS, submission over 465 (TLS).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1667/ — email bombing: hundreds or thousands of messages in quick succession.
- Detection: https://attack.mitre.org/techniques/T1667/ — DET0355 AN1009: excessive connections or inbound message counts to one recipient in mail server logs.

**References.**
- ATT&CK: T1667 https://attack.mitre.org/techniques/T1667/ — Email Bombing
- CAPEC: none found — searched: fetch_intel.py T1667 --capec (no pattern mapped)
- CVE: none found — searched: ATT&CK T1667 page (volume abuse, no vulnerability)

### Rules 1093475 and 1093476 — T1189 drive-by, HTML Exploit I (HTA, Shadyantra landing)

**Attack.** The victim browses to an exploit-kit landing page (Shadyantra, a PHP kit on Apache inspired by Phoenix: its exploitselector.php fingerprints browser and OS and serves a matching exploit). "HTML Exploit I - HTML Compiler" delivers an HTML Application: an HTML page with an HTA:APPLICATION element and VBScript that mshta.exe runs outside the browser sandbox, creating WScript.Shell to run commands.

**Signal.** 1093475: HTTP, server to client, a response body holding `<hta:application`; HTA is a desktop-application format no ordinary web page carries, so a web response with it is an executable script delivery. 1093476: HTTP, client to server, a request for `/exploitselector.php`, the kit's landing script named in its README; a constant of the tool.

**Rule logic.** 1093475: `alert http`, `flow:to_client,established`, `file_data; content:"<hta:application",nocase,fast_pattern`. 1093476: `alert http`, `flow:to_server,established`, `http_uri; content:"/exploitselector.php",nocase,fast_pattern`.

**Look-alikes.** Intranet sites that still ship HTA admin tools (1093475 is a policy rule and alerts on them); a different PHP application with a script of the same name (1093476, unlikely). The kit being the dataset's tool is an assumption (see Deviations). benign-browse, the shadyantra lab's benign trace and the 11 gating scenarios gave 0; http-exe-download (extra) 0.

**Evasions.** HTA served compressed with an encoding Snort cannot decode, split across script-built strings, or fetched by mshta over HTTPS; a renamed kit script or a kit behind a redirector (1093476). The lab HTA is a documented-behaviour reimplementation: the dataset's exact Shadyantra exploit files are operator-supplied and not in the kit's repository.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — drive-by compromise via a visited website.
- Attack: https://attack.mitre.org/techniques/T1218/005/ — mshta executes .hta files fetched from URLs.
- Attack: https://github.com/beetlestance/Exploit-Kit---Shadyantra/blob/c1f083880a4e610182420a2a395398e30ff1204a/README.md — the kit; the client opens /shadyantra/exploitselector.php (line 21).
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/rules/emerging-policy.rules — ET POLICY "Possible HTA Application Download" (sid 2022520, line 2461) keys on the .hta URI.

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise; T1218.005 https://attack.mitre.org/techniques/T1218/005/ — System Binary Proxy Execution: Mshta
- CAPEC: none found — searched: fetch_intel.py T1189 --capec (no pattern mapped)
- CVE: none found — searched: ATT&CK T1189 page and the Shadyantra README (exploits are operator-supplied; none named)

### Rules 1093480, 1093481 and 1093482 — T1189 drive-by, HTML Exploit II (executable download)

**Attack.** The exploit-kit page forces a download: its HTML carries a meta refresh whose target is an executable, so the browser fetches payload.exe without a click, and the server returns a Windows PE file for the user to run. The Shadyantra landing request (1093482) is the same kit constant as 1093476.

**Signal.** HTTP, server to client. 1093480: an HTML body with `<meta http-equiv="refresh" ... url=...` whose target ends in .exe, .scr, .hta or .lnk — download pages normally offer a link the user clicks (as the http-exe-download look-alike does), not an automatic refresh to an executable. 1093481: a response body that starts with `MZ`, the DOS/PE executable header — a policy alert for any Windows executable over clear-text HTTP. 1093482: request for /exploitselector.php.

**Rule logic.** 1093480: `alert http`, `flow:to_client,established`, `file_data; content:"http-equiv",nocase,fast_pattern` + PCRE `<meta[^>]+http-equiv\s*=\s*["']?refresh[^>]*url\s*=\s*[^"'>\s]+\.(exe|scr|hta|lnk)`. 1093481: `file_data; content:"MZ",depth 2`. 1093482: `http_uri; content:"/exploitselector.php",nocase`.

**Look-alikes.** 1093480: download sites that auto-start the installer with a meta refresh. 1093481: every executable download over HTTP — 2 alerts on http-exe-download (base rate) and 1 on phish-link-download (also an executable download). benign-browse, the 11 gating scenarios and the shadyantra-lab benign gave 0 for all three.

**Evasions.** JavaScript (location.href, a hidden iframe) instead of a meta refresh, a refresh to a script URL that serves an exe, a zipped or encrypted payload, HTTPS; for 1093481 a payload that is not a PE (MSI, script) or chunked/compressed bodies Snort cannot normalise.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — drive-by compromise, exploit or payload delivered on visiting a page.
- Attack: https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/meta/http-equiv — http-equiv refresh redirects the browser (line 1750 of the fetched page).
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/rules/emerging-policy.rules — ET POLICY "PE EXE or DLL Windows file download HTTP" (sid 2018959, line 1325): file_data "MZ" at the start.

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise
- CAPEC: none found — searched: fetch_intel.py T1189 --capec (no pattern mapped)
- CVE: none found — searched: ATT&CK T1189 page

### Rules 1093485, 1093486 and 1093487 — T1505.003 web shell (HTTP)

**Attack.** The adversary has planted a web shell (a server-side script) on the web server and drives it over HTTP: each request passes an operating-system command in a cmd parameter (GET query or POST body) and the response returns the command output. In the lab, curl sends cmd=id, cmd=whoami and a POST cmd=cat%20/etc/passwd to an inert CGI that answers uid=0(root) gid=0(root) groups=0(root).

**Signal.** HTTP. 1093485: client to server, request URI with a cmd= parameter whose value is a discovery command (id, whoami, cat /etc/passwd). 1093486: the same in a POST body. 1093487: server to client, a response body holding the id(1) output format uid=N(name) gid=N(. Web applications do not pass shell commands as parameter values, and web pages do not return a process identity line.

**Rule logic.** 1093485: `alert http`, `flow:to_server,established`, `http_uri; content:"cmd=",nocase,fast_pattern` + PCRE `[?&]cmd=(?:id|whoami|cat(\s|\+|%20)+(/|%2f)etc(/|%2f)passwd)(?:&|$)`i. 1093486: `http_client_body`, same PCRE anchored at `^|&`. 1093487: `flow:to_client,established`, `file_data; content:"uid=",fast_pattern` + PCRE `uid=\d+\([^)\s]+\)\s+gid=\d+\(`.

**Look-alikes.** Documentation pages showing id output (1093487), admin or CTF apps with a cmd parameter (1093485/86). benign-browse, benign-mail, all 12 scenarios and the batch-2 HTTP traces gave 0.

**Evasions.** Another parameter name (c, exec, a China Chopper-style POST of code), other commands (uname, ls, dir), encoded or encrypted shell traffic (base64, AES web shells such as Behinder/Godzilla), Windows output (whoami returns domain\user, not caught by 1093487), HTTPS.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1505/003/ — web shells: server-side scripts that give a command line on the web server.
- Attack: https://gitlab.com/kalilinux/packages/webshells/-/raw/kali/master/php/simple-backdoor.php — reads $_REQUEST['cmd'] and runs it (line 5); usage example ?cmd=cat+/etc/passwd (line 15).
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/rules/emerging-attack_response.rules — GPL ATTACK_RESPONSE "id check returned root/userid" (sids 2100498, 2101882; lines 173, 197).

**References.**
- ATT&CK: T1505.003 https://attack.mitre.org/techniques/T1505/003/ — Server Software Component: Web Shell; T1033 https://attack.mitre.org/techniques/T1033/ — System Owner/User Discovery
- CAPEC: CAPEC-650 https://capec.mitre.org/data/definitions/650.html — Upload a Web Shell to a Web Server
- CVE: none found — searched: ATT&CK T1505.003 page (post-compromise tool, no vulnerability)

## Results per trace

All provenance lines are `PASS provenance <trace>: lab capture, sha256 … matches, cyberlab verify N check(s) ok` from `test_rule.sh`.

| Trace | Kind | Provenance | Frames | Role | Alerts |
|---|---|---|---|---|---|
| `~/experiments/attack-us26-b3/traces/smtp-delivery/internal-phish.pcap` | generated (G2 lab) | lab capture, sha256 7d0f43497743 | 21 | attack T1534 | 1093450: 1; all other sids 0 |
| `~/experiments/attack-us26-b3/traces/smtp-delivery/phish-attachment.pcap` | generated (G2 lab) | lab capture, sha256 b710e72a1cce | 21 | attack T1566.001 | 1093455: 1, 1093456: 1; others 0 |
| `~/experiments/attack-us26-b3/traces/smtp-delivery/email-enum.pcap` | generated (G2 lab) | lab capture, sha256 3f2086465fb8 | 105 | attack T1589.002 | 1093465: 2, 1093466: 6; others 0 (1093470: 0) |
| `~/experiments/attack-us26-b3/traces/smtp-delivery/email-bomb.pcap` | generated (G2 lab) | lab capture, sha256 10a3b44d2653 | 2101 | attack T1667 | 1093470: 70; others 0 (1093465/66: 0) |
| `~/experiments/attack-us26-b3/traces/smtp-delivery/benign-mail.pcap` | generated (G2 lab) | lab capture, sha256 06113223183b | 21 | benign (gating, every file) | 0 for every sid |
| `~/experiments/attack-us26-b3/traces/http-delivery/driveby-html-compiler.pcap` | generated (G2 lab) | lab capture, sha256 ec8dab1e71c2 | 20 | attack T1189-HTTP1 | 1093475: 1; others 0 |
| `~/experiments/attack-us26-b3/traces/http-delivery/driveby-exe-download.pcap` | generated (G2 lab) | lab capture, sha256 72ef31fb551d | 20 | attack T1189-HTTP2 | 1093480: 1, 1093481: 1; others 0 |
| `~/experiments/attack-us26-b3/traces/http-delivery/webshell.pcap` | generated (G2 lab) | lab capture, sha256 e4b3625213be | 28 | attack T1505.003 | 1093485: 2, 1093486: 1, 1093487: 2; others 0 |
| `~/experiments/attack-us26-b3/traces/http-delivery/phish-link-download.pcap` | generated (G2 lab) | lab capture, sha256 3fc39a345ab9 | 20 | attack T1566.002 | 1093460: 1; 1093481: 1 (extra, exe download); others 0 |
| `~/experiments/attack-us26-b3/traces/http-delivery/benign-browse.pcap` | generated (G2 lab) | lab capture, sha256 961e9ecc056c | 30 | benign (gating, every file) | 0 for every sid |
| `~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/win-keepalive.pcap` | default benign set | lab capture (lab benign-noise), sha256 147da406c508 | 74 | default set: --benign (attached) for every file | 0 for every sid |
| `~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/tls-retry-reset.pcap` | default benign set | lab capture (lab benign-noise), sha256 b1d3d022d854 | 36 | default set: --benign (attached) for every file | 0 for every sid |
| `~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/tls-retry-reset-nat.pcap` | default benign set | lab capture (lab benign-noise), sha256 9ca2a98ae898 | 180 | default set: --benign (attached) for every file | 0 for every sid |
| `~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/browser-cdn-burst.pcap` | default benign set | lab capture (lab benign-noise), sha256 78de9bf19e02 | 190 | default set: --benign (attached) for every file | 0 for every sid |
| `~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/dns.pcap` | default benign set | lab capture (lab benign-noise), sha256 1d113e5ef945 | 20 | default set: --benign (attached) for every file | 0 for every sid |
| `~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/rdp.pcap` | default benign set | lab capture (lab benign-noise), sha256 c78cfbf63541 | 30 | default set: --benign (attached) for every file | 0 for every sid |
| `~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/smb.pcap` | default benign set | lab capture (lab benign-noise), sha256 c92490b5f4f9 | 42 | default set: --benign (attached) for every file | 0 for every sid |
| `~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/internet-scan.pcap` | default benign set | lab capture (lab benign-noise), sha256 9d7d5bc3b8e4 | 45 | default set: --benign (attached) for every file | 0 for every sid |
| `~/experiments/attack-us26-b3r/traces/benign-lookalikes/dns-cdn.pcap` | default benign set (look-alike) | lab capture (lab us26-improve-labs-benign), sha256 2c8715dff03d | 24 | default set: --benign (attached) for every file | 0 for every sid |
| `~/experiments/attack-us26-b3r/traces/benign-lookalikes/rdp-tls.pcap` | default benign set (look-alike) | lab capture (lab us26-improve-labs-benign), sha256 a049bfbd09f0 | 70 | default set: --benign (attached) for every file | 0 for every sid |
| `~/experiments/attack-us26-b3r/traces/benign-lookalikes/tls-nosni.pcap` | default benign set (look-alike) | lab capture (lab us26-improve-labs-benign), sha256 1be8ccb3501b | 45 | default set: --benign (attached) for every file | 0 for every sid |
| `~/experiments/attack-us26-b3r/traces/benign-lookalikes/http-exe-download.pcap` | default benign set (look-alike) | lab capture (lab us26-improve-labs-benign), sha256 6ca344f31951 | 30 | default set, look-alike: --benign for 1093450, 1093460, 1093465/66, 1093470, 1093485/86/87; --extra for the file-download-policy files 1093455, 1093475, 1093480 | 0 for every sid except 1093481: 2 (base rate) |
| `lab/snort/G2/shadyantra.pcap` (DGX: `rulegen/snort-G2/labs/attack-us26-b3r-snort-g2-shadyantra/out/`) | generated this run | lab capture (reimplementation), sha256 c61e23e269f2 | 20 | attack, scoped to 1093476 and 1093482 | 1093476: 2, 1093482: 2; others 0 |
| `lab/snort/G2/benign.pcap` (same lab) | generated this run | lab capture, sha256 51093da384cc | 52 | benign, gating for 1093475 and 1093480 files | 0 for every sid |
| batch 2 `samba-ad/out/benign.pcap`, `forced-auth/out/benign.pcap`, `loic/out/http.pcap`, `loic/out/benign.pcap` | real-protocol labs (batch 2) | --extra | 159 / 58 / 1200 / 50 | extra negatives, every file | 0 for every sid |

HOME_NET note: no rule uses `$HOME_NET`/`$EXTERNAL_NET`, so the benign-noise HOME_NET (198.51.100.160/28) does not matter.

## Constants (per rule file, also on each file's Constants: line)

| Rule | Constant | Source (fetched in this run) |
|---|---|---|
| 1093450 | IP-literal URL host | ATT&CK T1566.002 Description |
| 1093450 | login, logon, signin, owa, verify, password | lab-only — lure path words of a credential-harvest page; ATT&CK T1534 "sites that mimic login interfaces" |
| 1093455 | macroEnabled.12 | IANA media-types.txt lines 1337, 1348, 1364 |
| 1093456 | .docm, .xlsm, .pptm | IANA per-type registrations, "File extension(s)" lines 40/41/40 |
| 1093460 | first/second extension lists | ATT&CK T1036.007 Description; ET emerging-info lines 2035–2039 |
| 1093465 | 550 | RFC 5321 line 2830 |
| 1093466 | RSET | RFC 5321 line 2106; Metasploit smtp_enum.rb line 203 |
| 1093470 | DATA | RFC 5321 line 2066 |
| 1093465/66/70 | counts and windows | lab-only design choices (see Signal) |
| 1093475 | <hta:application | Microsoft "Introduction to HTML Applications" (ms536496) line 792 |
| 1093476, 1093482 | /exploitselector.php | Shadyantra README line 21 (@c1f0838) |
| 1093480 | http-equiv refresh; exe, scr, hta, lnk | MDN http-equiv line 1750; ATT&CK T1036.007 |
| 1093481 | MZ at body start | ET emerging-policy line 1325 (sid 2018959) |
| 1093485/86 | cmd parameter; cat /etc/passwd | Kali simple-backdoor.php lines 5, 15 |
| 1093485/86 | whoami | ATT&CK T1033 Description |
| 1093487 | uid= … gid= | coreutils src/id.c lines 362, 367 |

Lab and source agree on every matched constant; the lab's lab-only artefacts (swaks X-Mailer, "User unknown in local recipient table", /owa/ path, the HTA title "Flash Player Update", the IE User-Agent) are not matched.

## Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Image | `snort.sh info` | INFO image snort-rule-generator/snort:3.7.3.0 7a0cabd7a93c 3.7.3.0 | — |
| Feasibility | `snort.sh buffers smtp`; `probe phish-attachment.pcap smtp`; `probe webshell.pcap http_inspect` | smtp: file_data, vba_data, js_data (MIME part headers not in file_data → raw payload); smtp packets=26, b64_attachments=1; http_inspect requests=3, post_requests=1 | SUPPORTED |
| Provenance | `test_rule.sh` | every --attack/--benign: lab capture, sha256 matches, cyberlab verify ok | PASS |
| Lint / runtime | `test_rule.sh` | text rules = baseline 219 + N per file, exit 0 | PASS (1093455 iter 1 failed lint: a `;` inside the PCRE; fixed as \x3b, iter 2 PASS) |
| Detection / FP | `test_rule.sh --sid ...` per file; final evidence: `evidence/1093450-iter2`, `1093455-iter3`, `1093460-iter2`, `1093465-iter4`, `1093470-iter4`, `1093475-iter3`, `1093480-iter3`, `1093485-iter2` (run on the final rule files) | table above | PASS ×8 |
| Profiles | `test_rule.sh --profiles rule-test` (attack + own benign, traces from `~/experiments/attack-us26-b3/labs/G2/*/out/`), evidence `evidence/<file>-profiles` (`-profiles2` for 1093465 and 1093470 after the count change) | all 8 files RESULT PASS: checksum-bad and pcapng copies of every attack and benign trace (G2 lab out/ copies and the shadyantra lab) give the same verdict as the original with -k none; NOTE profile on every original attack trace: 0 alerts in the default -k all mode because the lab captures carry offloaded (bad) TCP checksums, so the evaluation needs `-k none` | PASS (+ NOTE: -k none needed) |
| Attack-signal check | `check_attack_signal.py --report snort-G2.md --rule <file> --require-strength` | 172 PASS, 3 WARN (Constants entries that cite an ATT&CK page "section Description" without a numbered section: 1093450 IP-literal host, 1093480 exe/scr/hta/lnk, 1093485 whoami), RESULT PASS, exit 0 | PASS |
| tests/ registration, regression, PR | — | skipped: git and the rules repo's tests/ are out of scope for a blind writer (no git allowed) | — |
| Existing-rule search | ET Open snort-2.9.0 emerging-policy / -info / -attack_response / -web_server | related: 2018959 (PE download), 2022520 (.hta URI), 2035030 (double extension, Discord only), 2100498/2101882 (id output), web-shell URI rules for named shells; none for SMTP enumeration, bombing, macro attachments or Shadyantra | — |

## Deviations

- **Container label:** the task gives `SRG_DOCKER_LABEL=attack-us26-b3r-snort-g2`, but `srg_docker.sh` accepts only key=value; every `test_rule.sh`/`snort.sh` run used `attack-us26-b3r-snort-g2=1` (`paths.env` was fixed before the first test run). The first tshark helper containers (trace dumps, `--rm`) were labelled `attack-us26-b3r=snort-g2`; later ones `attack-us26-b3r-snort-g2=1`. None is left running.
- **Threshold double counting:** Snort 3.7.3 counted each client SMTP command twice in `detection_filter` (RSET and DATA; the server's 550 replies once). The client-side counts were doubled (RSET 4→8, DATA 30→60) so the rules fire from the 5th RSET and the 31st DATA as designed; `Signal:`/`Constants:` lines say so. Earlier iterations: `evidence/1093465-iter1..4`, `evidence/1093470-iter1..4`.
- **Skill steps skipped (no git):** repo sync, Step 7 (`register_test.sh`, `regression.sh`) and Step 9 (PR). Approval gates taken unattended: design choices as recorded here.
- **Shadyantra source and assumption:** that beetlestance/Exploit-Kit---Shadyantra is the dataset's "Shadyantra" is an assumption (same name, a PHP exploit kit served from Apache). The shadyantra trace was built from the same README line the rule matches, so it proves the rule matches the request, not the shape of a real Shadyantra session; the kit's `Content-Type: text/html; charset=Windows-1251` response (exploitselector.php line 144) and its redirects were not reproduced (fidelity entry in `lab/snort/G2/mission.md`, `mechanism-shadyantra.md`). The G2 lab README cites github.com/MrSqar-Ye/Shadyantra, which returns 404; the Shadyantra exploit kit found by `gh search repos Shadyantra` is beetlestance/Exploit-Kit---Shadyantra (README: "Exploit-Kit---Shadyantra", Phoenix-inspired, served from Apache, client opens exploitselector.php). Its HTML Compiler / Executable Download exploits are operator-supplied (`exploits/` holds only browser-crash demos), so the HTA and MZ markers stay documented-behaviour, and the kit constant was tested on a new reimplementation trace (`lab/snort/G2/shadyantra.pcap`).
- **Benign-noise copy:** used `labs/benign-noise/out/` instead of `traces/benign-noise/` (same sha256) because `test_rule.sh` needs the lab's `verify.json`.
- **1093480 look-alike gate:** the file run had to pass `http-exe-download` as `--extra` because policy sid 1093481 shares the file; a single-sid run (`evidence/1093480-lookalike-gate`) gave 0 alerts for 1093480 on it as `--benign` but FAILed the shape check (other alerting rules in the file), as `test_rule.sh` requires all alerting sids to be listed.
- **Multi-rule files and Strength:** `check_attack_signal.py` reads the first `Strength:` line of a file; the other rules' strengths are on `# Strength of rule <sid>:` lines and in *Rules by strength*.
