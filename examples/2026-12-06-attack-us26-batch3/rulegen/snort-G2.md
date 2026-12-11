# Snort 3 blind rule writer — group G2 (email and web delivery), ATT&CK NetworkEnterprise-US26 batch 3 (#91)

**Engine:** Snort 3.7.3.0 (`snort-rule-generator/snort:3.7.3.0`, image 7a0cabd7a93c), run only on the DGX through `$SRG/skills/snort-rule-generator/scripts/snort.sh` (SRG = clone of this branch at d6b1d86). Replays use checksum mode none (`-k none`, the `test_rule.sh` default).
**Writer:** snort-G2, unattended (design choices taken by the writer and recorded here). sid range used: 1091450–1091485 (of 1091450–1091519), rev 1.
**Date:** 2026-12-06.

## Result
**8 rules written, one per capture, all `test_rule.sh` RESULT PASS on the first iteration.** All 8 group-G2 captures have a rule. No capture was left without a rule. Every rule is silent on the same-protocol benign lab traces, the writer's hard-negative traces, all 8 benign-noise scenarios, and 43 cross-protocol traces from batch 2 and other batch-3 groups. Two rules are weak by design, and they are named that way below:
- 1091450 (T1534) is a **heuristic**: it matches the lure content.
- 1091480 (T1189-HTTP2) is **presence-style**: it fires on any cleartext Windows-executable download.

## Fairness statement
- **Given (all I was told):** the 8 G2 capture names and their metadata lines (group, tactic, technique, sub, origin, attack, protocol, tool).
- **Looked at:**
  - ATT&CK pages fetched this run with `fetch_intel.py`: T1534, T1566.001, T1566.002, T1589.002, T1667, T1189, T1505.003, T1218.005.
  - CAPEC mappings (`--capec`) and pages: CAPEC-163, CAPEC-98, CAPEC-650 and CAPEC-407 (rejected: Pretexting does not describe RCPT probing).
  - RFC 3463 and RFC 5321 (rfc-editor.org), the swaks README (github raw), and Microsoft's Office 2007 MIME type table (learn.microsoft.com).
  - ET Open `emerging-all.rules`, fetched this run from `https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules` into my DGX work dir and grepped as the detection-source search.
  - The batch-3 G2 lab docs and lab sources (`lab/shared/G2/`), the G2 lab traces (tshark follow-stream to see the markers), and the batch-2 snort-G1 report (for structure).
  - The Shadyantra GitHub URL returned 404, so it is not cited.
- **Not touched:** nothing under `~/datasets/`, no US26 or CSE-CIC-IDS2018 pcap or CSV, no paper per-technique tables, no other writer's work dir or rule file. No rule keys on a lab constant: not `shell.cgi`, `invoice-884213`, `lab.test`, `recon.test`, `spam.test`, the swaks X-Mailer, the lab addresses, or the lab's `application/x-msdownload` AddType.

## Lab method and provenance labels
**Traces from the G2 lab builder** (`~/experiments/attack-us26-b3/traces/`, docs in `lab/shared/G2/README.md`). All are cyberlab lab captures and passed `cyberlab verify`.

| Trace | Use | Provenance | sha256 (12) |
|---|---|---|---|
| smtp-delivery/internal-phish | attack T1534 | real (swaks → Postfix 3.7.11) | 7d0f43497743 |
| smtp-delivery/phish-attachment | attack T1566.001 | real (swaks, inert .docm) | b710e72a1cce |
| smtp-delivery/email-enum | attack T1589.002 | reimplementation (python RCPT prober, real Postfix oracle) | 3f2086465fb8 |
| smtp-delivery/email-bomb | attack T1667 | real (swaks, 100 messages) | 10a3b44d2653 |
| smtp-delivery/benign-mail | benign | real (swaks) | 06113223183b |
| http-delivery/driveby-html-compiler | attack T1189-HTTP1 | reimplementation (Apache 2.4.71 serves inert HTA) | ec8dab1e71c2 |
| http-delivery/driveby-exe-download | attack T1189-HTTP2 | reimplementation (inert MZ stub) | 72ef31fb551d |
| http-delivery/webshell | attack T1505.003 | reimplementation (inert CGI, echoes a fixed string) | e4b3625213be |
| http-delivery/phish-link-download | attack T1566.002 | reimplementation (cloned login page + inert invoice.pdf.exe) | 3fc39a345ab9 |
| http-delivery/benign-browse | benign | real (curl → Apache) | 961e9ecc056c |

**Extra traces I generated.** The supplied benign traces are thin: no link, no attachment, no 550, no parameters, no downloads. I ran my own copies of the two G2 labs as cyberlab labs `snort-g2-smtp` and `snort-g2-http` (TEST-NET-3 203.0.113.224/28 and .240/28, at most 3 containers each, label `attack-us26-b3-snort-g2`). Sources and traces are in `lab/snort/G2/`, with `SHA256SUMS`, each trace's `.provenance.json`, and a `verify.json` in which every check is ok. I confirmed the contents with tshark. The SMTP benign-hard first message carries both URLs and both MIME parts (wordprocessingml `.docx`, `application/pdf`). Every HTTP benign-hard request returned 200 with a body: `report.pdf` as application/pdf, `archive.zip` as application/zip, `notes.txt` as text/plain. The 4 lab images (`cyberlab-attack-us26-b3-snort-g2-{smtp,http}-{victim,generator}`) are kept on the DGX for reproduction. No containers are left running.

| Trace | Use | Provenance | sha256 (12) | What it holds |
|---|---|---|---|---|
| snort-g2-smtp/benign-hard | benign (hard negative) | real (swaks → Postfix) | b626406e82d5 | 6 mails. The first has a hostname login link (`https://intranet.lab.test/wiki/login`), an IP-literal link to a non-login path, and `.docx` + `.pdf` attachments. One mistyped recipient gets one `550 5.1.1`. 5 reminder mails follow in a row. |
| snort-g2-smtp/email-enum-long | attack (extra threshold evidence) | reimplementation (same prober, 30 candidates, sessions of 10 because Postfix drops a session after `smtpd_hard_error_limit`=20) | 9200312f58fb | 30 RCPT probes, 25 × 550, no DATA |
| snort-g2-http/benign-hard | benign (hard negative) | real (curl → Apache) | 1c1fb91376c6 | `?cmd=view&id=3`, a search query, a form POST `user=…&pass=…`, and `.pdf`, `.zip`, `.txt` downloads |

**Benign-noise set:** the 8 cyberlab default scenarios from `~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/` (the copy that has `verify.json`), all attached as `--benign`. Every rule uses `any` on both address sides (no `$HOME_NET`/`$EXTERNAL_NET`), so the scenarios' pinned HOME_NET 198.51.100.160/28 does not affect any verdict.

## Per-technique results
Gate = `test_rule.sh` (prelint, rule shape, lint, cyberlab provenance, runtime, attack ≥ 1, benign 0), with every other G2 attack trace passed as `--extra`. Same-protocol benign = the lab's benign trace plus my benign-hard trace. Benign-noise = 8 scenarios. Evidence is in `lab/snort/G2/evidence/<sid>/` (`summary.txt`, `test.log`).

| Capture | sid | Signal (short) | Provenance of attack trace | Attack alerts | Same-proto benign | 8 benign-noise | Gate |
|---|---|---|---|---|---|---|---|
| T1534-Internal_Spear-phishing-SMTP | 1091450 | IP-literal URL to a login path in an SMTP mail body (heuristic) | real | 1 | 0 / 0 | 0 each | PASS |
| T1566.001-Phishing-SMTP | 1091455 | macro-enabled OOXML MIME type or .docm-family attachment name in SMTP | real | 1 | 0 / 0 | 0 each | PASS |
| T1566.002-Phishing | 1091460 | double-extension `.<doc>.exe` in HTTP URI | reimplementation | 1 | 0 / 0 | 0 each | PASS |
| T1589.002-Gather_Victim_Identity_Information-SMTP | 1091465 | > 3 `550 5.1.1` replies / 60 s to one client | reimplementation | 2 (lab) / 22 (enum-long) | 0 / 0 | 0 each | PASS |
| T1667-Email_Bombing-TCP | 1091470 | > 50 `MAIL FROM:` / 60 s from one source, any port | real | 50 | 0 / 0 | 0 each | PASS |
| T1189-Drive-by_Compromise-HTTP1 | 1091475 | `<hta:application` in HTTP response body | reimplementation | 1 | 0 / 0 | 0 each | PASS |
| T1189-Drive-by_Compromise-HTTP2 | 1091480 | HTTP 200 response body starting `MZ` (presence-style) | reimplementation | 1 | 0 / 0 | 0 each | PASS |
| T1505.003-Server_Software_Component-HTTP | 1091485 | `cmd` HTTP parameter (query or body) starting with an OS command | reimplementation | 3 | 0 / 0 | 0 each | PASS |

**Cross-fires among G2 attack traces (`--extra`, informational):** only 1091480 fires outside its own capture, on phish-link-download (1 alert). That is expected, because that capture also downloads an MZ payload. Every other rule gives 0 on every other G2 trace.

**Cross-protocol negatives (`snort.sh replay`, all 8 rules loaded together, `-k none`):** 0 alerts on 43 traces, every replay exit 0 with packets analyzed > 0 (`lab/snort/G2/evidence/cross-negatives.txt` lists exit code, packets and alerts per trace):
- batch-2 refresh samba-ad (7), forced-auth (9) and loic (4)
- batch-3 caldera-http (2), g3-faketls (2), g3-http-c2 (6, including msf-http and regsvr32), g3-tls-c2 (4), g3-xmrig-stratum (2) and samba-ad (7)

Positive control in the same run (not counted in the 43): webshell.pcap gives 3 alerts.

**Capture profiles (`--profiles rule-test`, cyberlab's checksum-bad + pcapng copies, all 8 rules, attack + lab benign):** every profile line is PASS. Each rule also prints `NOTE profile original default(-k all)`: the lab traces carry offloaded (bad) TCP checksums, so under Snort's default `-k all` every rule gives 0, and under `-k none` they fire. pcapng replays are identical to pcap. **The benchmark must replay these rules with `checksum_mode: none`**, as in batch 2. Logs: `lab/snort/G2/evidence/<sid>-profiles.log`. These runs used a read-only copy of `traces/<lab>/` laid out as `profcopy/<lab>/out/` in my work dir, because `test_rule.sh --profiles` requires a `<lab>/out/` path. The shared traces were not modified.

## How the attack works and how the rule detects it

### Rule 1091450 — T1534 Internal spearphishing (SMTP)

**Attack.** After compromising one internal mailbox or workstation, the adversary sends a colleague a lure from that trusted internal account. The mail asks the recipient to "verify" their mailbox through a link to a credential-harvest page. The dataset used MailEnabler and Thunderbird between domain-joined hosts. The lab uses swaks over a real Postfix server, which puts the same SMTP transaction on the wire.

**Signal.** The rule looks at SMTP client-to-server traffic (ports 25, 587 and 2525), in the DATA body. It looks for an http or https URL whose host is a bare IPv4 literal and whose path contains a login-page word (login, logon, signin, sign-in, owa, verify, password, auth, webmail). This is somewhat distinctive: internal mail normally links to named intranet hosts, and credential-harvest lures often point at a raw IP address. It is a **heuristic**. Apart from the lure, nothing on the wire separates internal phishing from ordinary internal mail.

**Rule logic.** `alert tcp any any -> any [25,587,2525]`, `flow:to_server,established`. The fast pattern is `content:"://"`, followed by a case-insensitive pcre for the IP-literal URL with a login-path word. There is no threshold, so the rule alerts once per matching segment or PDU (1 alert on the lab trace).

**Look-alikes.** Internal mail that links to a device admin page by IP, such as `http://10.0.0.1/login` for a printer or router, does match. A hostname login link does not match, and neither does an IP-literal link to a non-login path: both are in my benign-hard trace, which gave 0 alerts. Ordinary mail without links gave 0 (benign-mail).

**Evasions.** The rule misses:
- a lure that links to a hostname (a lookalike domain or a compromised site)
- HTML mail sent as quoted-printable, where `=` soft line breaks split the URL
- base64-encoded text bodies
- mail submitted over TLS (STARTTLS or port 465)
- a lure carried as an attachment rather than a link

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1534/ — internal spearphishing from a compromised trusted account to reach more users in the same organisation.
- Detection: none found — searched: ET Open emerging-all.rules (rules.emergingthreats.net/open/snort-2.9.0), grepped for SMTP phishing link rules.

**References.**
- ATT&CK: T1534 https://attack.mitre.org/techniques/T1534/ — Internal Spearphishing
- CAPEC: CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: attack.mitre.org T1534 page, ET Open references (social engineering, no vulnerability).

### Rule 1091455 — T1566.001 Spearphishing attachment (SMTP)

**Attack.** The adversary emails the victim a document whose macros run when the user opens it and enables content, usually framed as an invoice or a past-due notice. The capture's metadata says only "emails containing malicious documents". The lab sends an inert `.docm` invoice with swaks.

**Signal.** In SMTP client-to-server traffic, the rule looks for a MIME part header that either names a macro-enabled Office Open XML type (`application/vnd.ms-word|excel|powerpoint.*.macroEnabled.12`) or gives an attachment name ending in a macro-enabled extension (.docm, .dotm, .xlsm, .xltm, .xlam, .pptm, .potm, .ppam, .ppsm, .sldm). This is distinctive because Microsoft created a separate format for documents that carry macros, ordinary business mail uses .docx, .xlsx and .pdf, and the macro-enabled formats are the classic malicious-document carrier.

**Rule logic.** `alert tcp any any -> any [25,587,2525]`, `flow:to_server,established`. The fast pattern is `content:"Content-",nocase`, followed by a pcre with two alternatives: the macroEnabled MIME type, or `name=…<ext>m`. There is no threshold.

**Look-alikes.** Legitimate macro workbooks (finance and engineering teams) mailed internally do match, and the rule cannot tell them apart. My benign-hard trace gave 0 alerts: it has a .docx (wordprocessingml type) and a .pdf.

**Evasions.** The rule misses:
- legacy binary .doc or .xls files with VBA (same MIME type as macro-free documents)
- macro documents inside .zip, .iso or password-protected archives
- documents renamed to .docx while keeping their macros
- RFC 2231-encoded filenames, a generic MIME type, or a link to the document instead of an attachment
- SMTP over TLS

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/001/ — spearphishing emails with a malicious attachment, often Office documents with macros.
- Attack: https://learn.microsoft.com/en-us/previous-versions/office/office-2007-resource-kit/ee309278(v=office.12) — Office 2007 file types: .docm and the others map to `application/vnd.ms-*.macroEnabled.12`.
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open 2019615–2019620 "Office Document Containing AutoOpen/AutoExec Macro Via smtp" detect macro documents in SMTP.

**References.**
- ATT&CK: T1566.001 https://attack.mitre.org/techniques/T1566/001/ — Phishing: Spearphishing Attachment
- CAPEC: CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: attack.mitre.org T1566.001 page, ET Open references (macro abuse, no specific vulnerability).

### Rule 1091460 — T1566.002 Spearphishing link (payload download over HTTP)

**Attack.** The phishing mail carries a link. The victim follows it to a cloned page (SEToolkit) and downloads a payload disguised as a document. When run, the payload opens a session to the attacker (Metasploit). ASSUMED: the capture's protocol column is "-", so I take the HTTP fetch of the linked payload as the wire signal. The mail that carries the link is covered by the SMTP rules.

**Signal.** In HTTP client-to-server traffic, the rule looks for a normalised request URI whose last element has a document or media extension followed by `.exe` (e.g. `invoice.pdf.exe`), at the end of the path or before `?`, `#` or `&`. This is distinctive because a double extension exists only to hide an executable behind a harmless name, which Windows' default hidden-extensions setting helps along. Legitimate download sites name installers `setup.exe`, not `report.pdf.exe`.

**Rule logic.** `alert http`, `flow:to_server,established`. In `http_uri`, the fast pattern is `content:".exe",nocase`, followed by a pcre for `\.(pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|gif|zip|rar|7z|html?)\.exe([?#&]|$)`. There is no threshold.

**Look-alikes.** Hardly any benign software uses double-extension names. Plain `.exe` downloads and `.pdf` or `.zip` downloads do not match: benign-hard, benign-browse and the G2 driveby-exe-download trace (`/payload.exe`) all gave 0.

**Evasions.** The rule misses:
- a payload served from a single-extension or extension-less URL (`/dl?id=1`)
- `.scr`, `.js`, `.hta` or `.lnk` double extensions (only `.exe` is matched)
- a payload delivered inside an archive
- HTTPS links (the usual case today: then nothing is visible)

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/002/ — spearphishing emails with links that download malware.
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open 2013476 "ET POLICY SUSPICIOUS *.pdf.exe in HTTP URL" (and 2013478 for the header).

**References.**
- ATT&CK: T1566.002 https://attack.mitre.org/techniques/T1566/002/ — Phishing: Spearphishing Link
- CAPEC: CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: attack.mitre.org T1566.002 page, ET Open references.

### Rule 1091465 — T1589.002 Email address gathering by SMTP recipient probing

**Attack.** To build a target list, the adversary validates candidate addresses against the victim's mail server. In one SMTP session, the verifier sends MAIL FROM and then RCPT TO for each candidate and reads the reply: 250 means the mailbox exists, 550 means unknown. It resets and repeats without ever sending DATA. The dataset tools are theHarvester and bulk-email-verifier. The lab uses a python reimplementation against a real Postfix server, which supplies the 250/550 oracle.

**Signal.** In SMTP server-to-client traffic, the rule looks for replies with code 550 and enhanced status 5.1.1, which RFC 3463 defines as "Bad destination mailbox address". It alerts when more than 3 such replies reach the same client within 60 s. This is distinctive because a normal sender mistypes one or two recipients, while an enumerator draws a stream of unknown-mailbox rejections.

**Rule logic.** `alert tcp any [25,587,2525] -> any any`, `flow:to_client,established`, `content:"550",depth 3` followed by `content:"5.1.1",distance 1,within 5` (fast pattern), so both "550 5.1.1" and "550-5.1.1" match. `detection_filter:track by_dst, count 3, seconds 60` tracks the client side. The threshold comes from the RFC semantics and was checked on a longer trace, not fitted to the lab's 5 rejections: 2 alerts on the lab trace (the 4th and 5th rejections), 22 on my 30-probe trace.

**Look-alikes.** These do match:
- an outbound MTA delivering a mailing list with many stale addresses (the MTA is then the "client")
- a misconfigured application retrying a bad address several times a minute

A single typo does not match: benign-hard has one 550 and gave 0 alerts. Normal delivery gave 0.

**Evasions.** The rule misses:
- probing slower than 4 rejections a minute, or spread across source addresses
- VRFY or EXPN probing
- servers that accept every recipient (catch-all) or reject only after DATA
- servers that answer with other codes (e.g. 550 5.7.1 or 554)
- pipelined or coalesced replies, where a 550 is not at the start of the segment or PDU (`depth 3`)
- probing over STARTTLS
- passive collection (search engines, websites), which is invisible on the network

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1589/002/ — adversaries gather email addresses, including by probing and analysing responses from authentication or mail services.
- Attack: https://www.rfc-editor.org/rfc/rfc3463.txt — enhanced status code X.1.1 "Bad destination mailbox address".
- Detection: none found — searched: ET Open emerging-all.rules (rules.emergingthreats.net/open/snort-2.9.0), grepped for RCPT TO and VRFY (only GPL 2100654, an RCPT overflow, unrelated).

**References.**
- ATT&CK: T1589.002 https://attack.mitre.org/techniques/T1589/002/ — Gather Victim Identity Information: Email Addresses
- CAPEC: none found — searched: fetch_intel.py T1589.002 --capec (only the Pretexting pattern via the parent technique, which does not describe RCPT probing)
- CVE: none found — searched: attack.mitre.org T1589.002 page (reconnaissance, no vulnerability).

### Rule 1091470 — T1667 Email bombing

**Attack.** One sender floods a mail server with hundreds of messages addressed to the same mailbox. This buries legitimate mail and can hide a follow-up attack. The dataset tool is swaks. The lab sends 100 messages in about 4.5 s, one SMTP session per message.

**Signal.** In client-to-server TCP traffic on any port, the rule looks for a `MAIL FROM:` command at the start of a segment. It alerts when more than 50 arrive from the same source within 60 s. The capture is labelled TCP, so the rule does not bind to port 25. This is distinctive because an ordinary client or workstation sends a few messages a minute.

**Rule logic.** `alert tcp any any -> any any`, `flow:to_server,established`, `content:"MAIL FROM:",nocase,depth 10` (fast pattern) and `detection_filter:track by_src, count 50, seconds 60`. I set the threshold high to spare busy clients. It was not fitted: the lab trace gives 50 alerts (the 51st to 100th MAIL). The enumeration traces (10 and 30 MAIL commands) and the benign-hard 5-mail burst gave 0.

**Look-alikes.** These do match:
- an internal relay or smarthost forwarding more than 50 messages a minute from one IP (bulk notifications, newsletters, ticketing systems)

Ordinary mail clients do not reach the rate.

**Evasions.** The rule misses:
- a bombing spread over many sender IPs (botnet), or one that subscribes the victim to mailing lists, as the ATT&CK page describes
- a flood slower than 51 messages a minute
- SMTP over TLS, where the command is encrypted
- pipelined sessions in which MAIL FROM is not at the start of the segment

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1667/ — flooding targeted addresses with an overwhelming volume of messages.
- Attack: https://raw.githubusercontent.com/jetmore/swaks/develop/README.md — swaks, the scriptable SMTP transaction tool used to send the flood.
- Detection: none found — searched: ET Open emerging-all.rules (rules.emergingthreats.net/open/snort-2.9.0), grepped for SMTP flood and mail bomb rules.

**References.**
- ATT&CK: T1667 https://attack.mitre.org/techniques/T1667/ — Email Bombing
- CAPEC: none found — searched: fetch_intel.py T1667 --capec (no pattern maps to T1667)
- CVE: none found — searched: attack.mitre.org T1667 page (volumetric abuse, no vulnerability).

### Rule 1091475 — T1189 Drive-by compromise, HTML Application (HTML Exploit I)

**Attack.** A web page the victim browses serves an HTML Application (.hta). Windows runs the file with mshta.exe outside the browser sandbox, with full user rights, so embedded VBScript or JScript (e.g. `CreateObject("WScript.Shell")`) can run commands. The dataset used Apache and Shadyantra, an HTA payload builder. The lab's Apache serves an inert `update.hta`.

**Signal.** In HTTP server-to-client traffic, the rule looks for a decoded response body containing the `<HTA:APPLICATION` element (case-insensitive). This is distinctive because the element exists only in HTML Applications, and ordinary websites never serve HTA files to browsers.

**Rule logic.** `alert http`, `flow:to_client,established`, then `file_data` with `content:"<hta:application",nocase` (fast pattern). There is no threshold. It keys on the body, not on `Content-Type: application/hta`, so it still fires when the server labels the HTA as text/html.

**Look-alikes.** A web page that documents HTA development with the literal element unescaped matches (rare; documentation usually escapes `<`). Internal IT portals that genuinely distribute HTA tools also match. Benign browsing and benign-hard (a text file that mentions "HTA files") gave 0.

**Evasions.** The rule misses:
- an HTA without the optional `<HTA:APPLICATION>` element (mshta runs it anyway)
- an HTA delivered over HTTPS, inside an archive, or as an email attachment
- mshta fetching a remote script via a `javascript:` or `vbscript:` URL rather than an .hta file
- encodings that http_inspect does not decode

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — drive-by compromise through a user visiting a website.
- Attack: https://attack.mitre.org/techniques/T1218/005/ — abuse of mshta.exe to run malicious .hta files.
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open 2024195 "HTA File Download Flowbit Set" and 2024197 / 2024226 (HTA downloads by Content-Type application/hta).

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise; T1218.005 https://attack.mitre.org/techniques/T1218/005/ — System Binary Proxy Execution: Mshta
- CAPEC: none found — searched: fetch_intel.py T1189 --capec (no pattern maps to T1189)
- CVE: none found — searched: attack.mitre.org T1189 page, ET Open HTA rules (they cite a 2017 Office RTF-to-HTA vulnerability, a different delivery path, not this browser drive-by).

### Rule 1091480 — T1189 Drive-by compromise, executable download (HTML Exploit II)

**Attack.** A web page the victim browses (here `download.html` with a meta refresh) sends the browser straight to a Windows executable, and the user is lured into running it. The lab's Apache serves an inert MZ stub, `payload.exe`.

**Signal.** In HTTP server-to-client traffic, the rule looks for a 200 response whose decoded body starts with the DOS/PE magic bytes `MZ`. This is distinctive only in context: ordinary browsing returns HTML, scripts, images and documents. This is a **presence-style** rule ("a Windows executable was downloaded over cleartext HTTP"): it does not tell malicious from legitimate executables.

**Rule logic.** `alert http`, `flow:to_client,established`, `http_stat_code` with `content:"200"`, then `file_data` with `content:"MZ",depth 2`. There is no threshold.

**Look-alikes.** These do match:
- legitimate cleartext installer or update downloads (some vendor updaters, internal software shares over HTTP)
- the G2 phish-link-download trace (1 alert, also a malicious executable download)

Benign browsing and `.pdf`, `.zip` and `.txt` downloads gave 0.

**Evasions.** The rule misses:
- HTTPS delivery (nothing visible)
- executables inside archives, ISO or MSI containers, or encoded (base64, XOR) for a dropper to decode
- payloads that are scripts (HTA, JS, PowerShell) rather than PE files
- chunked or ranged responses where the first fragment seen is not at offset 0 (http_inspect normally reassembles these)

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — drive-by compromise through a user visiting a website.
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open 2064060 (x-msdownload response with `MZ` at file_data depth 2) and 2023768 (x-msdownload payload checks).

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise
- CAPEC: none found — searched: fetch_intel.py T1189 --capec (no pattern maps to T1189)
- CVE: none found — searched: attack.mitre.org T1189 page (the lab variant exploits no vulnerability).

### Rule 1091485 — T1505.003 Web shell

**Attack.** The adversary plants a server-side script on a web server and drives it over HTTP, passing operating-system commands in a request parameter and reading the output in the response. The dataset tool is Metasploit. The lab's inert CGI receives `cmd=id` and `cmd=whoami` in the query and `cmd=cat /etc/passwd` in a POST body. It never executes anything.

**Signal.** In HTTP client-to-server traffic, the rule looks for a parameter named `cmd` (query string or urlencoded body) whose value starts with a shell command name: id, whoami, uname, hostname, pwd, ls, dir, ipconfig, ifconfig, netstat, ps, cat, type, net, systeminfo, tasklist, wget, curl, nc, bash, sh, cmd or powershell. The name must be followed by a space, `%20`, `+` or the end of the value. This is distinctive because web applications do not take raw OS commands as parameter values, and the `cmd=<command>` pair is the archetypal web-shell request.

**Rule logic.** `alert http`, `flow:to_server,established`, `http_param:"cmd",nocase` followed by an anchored, case-insensitive pcre. The rule has no `content`, so lint prints a NOTE that it has no fast pattern. I accepted this: the pcre is evaluated only on HTTP requests that carry a `cmd` parameter. I did not test whether a `content` in `http_param` could serve as a fast pattern. There is no threshold. 3 alerts on the lab trace: both GETs and the POST.

**Look-alikes.** An application that really uses a `cmd` parameter with a value like `ls` or `type` would match, e.g. a router's admin CGI (often itself a sign of command injection). My benign-hard trace has `?cmd=view`, a search query and a form POST, and gave 0.

**Evasions.** The rule misses:
- shells that use other parameter names (`c`, `exec`, `z0`, China Chopper's random keys), cookies or headers
- base64-encoded or encrypted commands
- JSON or multipart bodies
- commands outside the list or prefixed by a path (`/bin/id`)
- HTTPS
- Metasploit sessions that move to a separate meterpreter TCP channel after deployment

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1505/003/ — web shells placed on web servers for persistent access, often taking commands over HTTP.
- Attack: https://capec.mitre.org/data/definitions/650.html — uploading a web shell that acts as a gateway to execute commands on the server.
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open 2016761 / 2016762 "WebShell - PHPShell" (`cmd=` in the URI) and 2016245 (web-shell output with `uid=`).

**References.**
- ATT&CK: T1505.003 https://attack.mitre.org/techniques/T1505/003/ — Server Software Component: Web Shell
- CAPEC: CAPEC-650 https://capec.mitre.org/data/definitions/650.html — Upload a Web Shell to a Web Server
- CVE: none found — searched: attack.mitre.org T1505.003 page, ET Open web-shell rules (planting a web shell is post-access persistence, not a specific vulnerability).

## No-rule captures
None. Every G2 capture has a cleartext network signal Snort can match. Two signals are weak, and their names say so:
- 1091450 is a content **heuristic**: internal phishing is otherwise indistinguishable from internal mail.
- 1091480 is **presence-style**: any cleartext executable download matches.

If the dataset's sessions ran over TLS (STARTTLS, 465 or HTTPS), none of these rules can see them.

## Design choices taken unattended (recorded per the skill's unattended mode)
- **One alerting rule per capture.** `test_rule.sh` accepts exactly one alerting sid per file, and the brief prefers one solid rule. I did not write the response-side web-shell rule (`uid=… gid=`): the lab CGI returns the same fixed string for every command, so it would be a lab artefact for whoami and the POST. I also did not write a `Content-Type: application/hta` variant: the body element is more invariant.
- **T1566.002 protocol "-"** → I modelled it as the HTTP payload fetch (stated in the rule).
- **T1667 protocol "TCP"** → the rule is port-agnostic. The wire is SMTP from swaks.
- **Thresholds** (1091465: 3 per 60 s by client; 1091470: 50 per 60 s by source) were chosen from protocol semantics. They were then checked on the lab traces, my longer enumeration trace and my 5-mail burst, without tuning.
- **SMTP rules are port-bound to [25,587,2525]**, except 1091470, which uses any port. **HTTP rules use `alert http`**, which is port-independent through the wizard.

## Deviations from the skill
- **No repo sync, no Step 7 (`register_test.sh`, `regression.sh`), no PR:** git commands are forbidden for writers in this batch, and the orchestrator commits. Rules are left uncommitted in the worktree.
- **The rules repo is the batch dir.** Rules are in `examples/2026-12-06-attack-us26-batch3/rules/`, named `<sid>.<capture>.rules` as the batch brief requires (not `<sid>.<snake_case>`). The `attack-signal.md` design notes are folded into this report rather than kept per rule.
- **Capture profiles** ran from a copy of the shared traces laid out as `<lab>/out/` (see above). My own extra traces were not profiled: they come from the same capture path (veth + tcpdump in the victim namespace) as the profiled lab traces.
- **Lab traces are reimplementations** for 5 of 8 attacks (HTA, exe, web shell, phish-link, enumeration). The markers are documented behaviour, not byte-exact tool output, so the dataset's real Shadyantra, Metasploit and SEToolkit wire may differ (see each rule's Evasions).

## Exact test commands (on the DGX)
```bash
. ~/experiments/attack-us26-b3/bin/env.sh
CLB=$CYBERLAB_DIR/skills/cyberlab/scripts; G=$B3/rulegen/snort-G2
cd $G/labs && CYBERLAB_TIMEOUT=180 $CLB/cyberlab run snort-g2-smtp benign-hard   # also: email-enum-long
CYBERLAB_TIMEOUT=120 $CLB/cyberlab run snort-g2-http benign-hard
bash $G/run-tests.sh all        # test_rule.sh per rule: attack + same-proto benign + 8 benign-noise (--benign) + all G2 attack traces (--extra)
bash $G/run-profiles.sh         # --profiles rule-test (checksum-bad, pcapng)
bash $G/run-xneg.sh             # all 8 rules on 43 cross-protocol traces (+ webshell positive control)
$SRG/skills/snort-rule-generator/scripts/snort.sh lint --rules $G/rules   # PASS, 8 rules, baseline 219 + 8
```
Copies of the three driver scripts are in `lab/snort/G2/evidence/`.

`skills/snort-rule-generator/scripts/check_attack_signal.py --report rulegen/snort-G2.md --rule rules/1091450…1091485 (8 files)` → RESULT PASS (152 PASS lines, 0 FAIL).
