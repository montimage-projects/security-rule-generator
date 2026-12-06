# MMT-Security rules — issue #91 batch 3, group G2 (email and web delivery: SMTP + HTTP)

Engine: **MMT-Security 1.2.20 (a78a4fd)** using **MMT-DPI 1.10.3 (6a0afb46)**, Docker image `attack-us26-b2/mmt:1.2.20` (arm64), through the `mmt-test-rule` / `dpi-lookup` shim (`~/experiments/attack-us26-b3/bin/env.sh`, which reuses the batch-2 shim). Every attribute each rule reads was checked with `dpi-lookup check` (all OK) and returned a non-zero count under `probe_attrs.sh` on the G2 traces.
Skill: `mmt-rule-generator` v1.17.0, run **unattended**, once per technique; design choices taken by the writer and recorded here.
Where: every test, capture and container ran on the DGX (`dgx-spark-remote`, Ubuntu 24.04 arm64). Nothing MMT-related ran on the Mac; rule XML and this report were written on the Mac and copied to `~/experiments/attack-us26-b3/rulegen/mmt-G2/`.
Git: no add, commit, stash, push, PR or issue (the orchestrator commits). One read-only `git log --oneline -1` was run in the DGX clone `$SRG` at the start (it printed d6b1d86); see Deviations.

**Overall status: PARTIAL.** All 8 rules (ids 395–402) pass their full gate: compile with -Werror, attack alerts on the lab trace and on its pcapng and checksum-bad profile copies, 0 alerts on 66 negative traces (the 8 cyberlab benign-noise traces, the G2 benign and cross-technique traces, the batch-2 real traces, the other batch-3 groups' traces, and two look-alike benign captures built for this run). PARTIAL because: (1) the SMTP rules (395, 396, 398, 399) and the HTTP body rules (400, 401, 402) parse `tcp.p_payload`, a DPI **WORKAROUND** (the smtp dissector exposes no command or reply fields; `http.data` was never extracted, count 0); (2) `--valgrind` is UNTESTED (the shim wraps the docker client); (3) four of the eight attack traces are documented-behaviour **reimplementations**, not the dataset's tools, so recall on the real tools is not shown. Rule 397 alone uses a dissected field only (`http.uri`).

## Fairness statement

**Given:** the technique ids and the 8 G2 capture metadata lines (group, capture, tactic, technique, sub, origin, attack, protocol, tool) from the brief, and nothing else about the dataset.

**Looked at (all fetched in this run):** `fetch_intel.py` pages for T1534, T1566, T1566.001, T1566.002, T1589.002, T1667, T1189, T1505.003, T1218.005, T1036.007 and CAPEC-98, 163, 650 (plus the CAPEC STIX mapping bundle; CAPEC-407 was listed for T1589 and rejected: Pretexting does not describe SMTP probing); RFC 3463 and RFC 5321; nmap `smtp-enum-users` documentation; IANA `vnd.ms-word.document.macroEnabled.12`; Apache httpd `mime.types`; Microsoft "Introduction to HTML Applications (HTAs)"; swaks home page; Snort rule doc 1:498 (id check returned root); NSA Mitigating-Web-Shells README; Metasploit `web_delivery.rb`; ET Open `emerging-smtp.rules` (GPL SMTP bad file attachment, sid 2100721); theHarvester and SEToolkit GitHub pages. The Shadyantra GitHub repo returned 404 and is not cited. Local copies were kept during the run and removed from the bundle afterwards, since third-party pages and tool source are not redistributed (`lab/mmt/G2/intel-not-committed.md`); the theHarvester and SEToolkit GitHub pages were only consulted and are not cited in any rule.
Lab docs read: `lab/shared/G2/README.md`, the G2 lab compose files and generator scripts (to reuse the images for look-alike captures).

**Not touched:** nothing under `~/datasets/` on the DGX; no US26 or CSE-CIC-IDS2018 pcap, CSV, label or paper per-technique table; no other writer's work dir or rule file of this batch (the shared `mmt-rules/` dir held only my files when I wrote them). The other groups' traces under `~/experiments/attack-us26-b3/traces/` were used only as negatives, as the brief allows.

## Lab method and provenance

- **G2 lab traces** (built by the G2 lab builder, `~/experiments/attack-us26-b3/traces/{smtp,http}-delivery/`, manifest `G2-MANIFEST.tsv`): **real** = real Postfix 3.7.11 + swaks (internal-phish, phish-attachment, email-bomb, benign-mail) and real Apache 2.4.71 + curl (benign-browse); **reimplementation** = email-enum (theHarvester / bulk-email-verifier RCPT verify against the real Postfix), driveby-html-compiler and driveby-exe-download (Shadyantra HTA / executable drive-by), webshell (Metasploit-style command web shell), phish-link-download (SEToolkit clone plus payload). All artifacts inert.
- **Look-alike benign captures built for this run** (`lab/mmt/G2/lookalike/`, **real** tools: the G2 lab-builder Postfix/swaks and Apache/curl images, driven by `smtp-gen.sh` / `http-gen.sh` from `harness.sh`; one internal no-egress bridge 192.0.2.224/27, 3 containers labelled `attack-us26-b3-mmt-g2`, torn down after):
  - `smtp-lookalike.pcap`: internal mail with ordinary intranet links, a mail with pdf and docx attachments, one mail to three recipients (one a typo), 10 digest mails to one mailbox in a few seconds, and two RCPT-then-QUIT address-verification probes.
  - `http-lookalike.pcap`: browsing with `jquery.min.js`, `report.2026.pdf`, `archive.tar.gz`, `?q=id&cmd=search`, `?command=status`, and a form POST containing the word ls.
  - Both are under 40 KB; hashes in `lookalike/SHA256SUMS`.
- **Negatives in the main matrix (`lab/mmt/G2/benign.list`, 61 traces; each rule runs on all except its own attack trace):** the 10 G2 traces, the 8 cyberlab benign-noise traces (browser-cdn-burst, dns, internet-scan, rdp, smb, tls-retry-reset, tls-retry-reset-nat, win-keepalive), the 20 batch-2 real traces (samba-ad, forced-auth, loic), and 23 traces of the other batch-3 groups (caldera-http, g3-faketls, g3-http-c2, g3-tls-c2, g3-xmrig-stratum, samba-ad). A second run per rule adds the 2 look-alikes plus the pcapng and checksum-bad copies of benign-mail and benign-browse as negatives, and the pcapng and checksum-bad copies of the attack trace as attacks. MMT rules carry no HOME_NET, so the 198.51.100.160/28 HOME_NET convention does not apply.

## Per-technique results

| Capture (metadata) | Rule | Provenance | Attack alerts | Benign alerts | Gate |
|---|---|---|---|---|---|
| T1534 Internal_Spear-phishing-SMTP | 395 smtp_internal_phish_link | real (swaks to Postfix) | internal-phish: 1 (pcap, pcapng, cksum-bad: 1 each) | 0 on 66 (incl. 8 benign-noise, smtp-lookalike) | PASS (PARTIAL: payload WORKAROUND) |
| T1566.001 Phishing-SMTP | 396 smtp_macro_or_exec_attachment | real (swaks, inert docm) | phish-attachment: 1 / 1 / 1 | 0 on 66 (pdf+docx look-alike silent) | PASS (PARTIAL: WORKAROUND) |
| T1566.002 Phishing (protocol "-") | 397 http_double_extension_download | reimplementation (SEToolkit chain over HTTP) | phish-link-download: 1 / 1 / 1 | 0 on 66 | PASS |
| T1589.002 Gather_Victim_Identity_Information-SMTP | 398 smtp_recipient_enumeration | reimplementation (RCPT verify, real Postfix) | email-enum: 1 / 1 / 1 | 0 on 66 (one-typo mail and 2 verify probes silent) | PASS (PARTIAL: WORKAROUND) |
| T1667 Email_Bombing-TCP | 399 smtp_mailbox_flood | real (swaks loop) | email-bomb: 1 / 1 / 1 | 0 on 66 (10-digest look-alike silent) | PASS (PARTIAL: WORKAROUND) |
| T1189 Drive-by_Compromise-HTTP1 (HTA) | 400 http_hta_delivery | reimplementation (Shadyantra HTA markers) | driveby-html-compiler: 2 / 2 / 2 (request + response) | 0 on 66 | PASS (PARTIAL: WORKAROUND) |
| T1189 Drive-by_Compromise-HTTP2 (exe) | 401 http_executable_download (class signal) | reimplementation (inert MZ stub) | driveby-exe-download: 1 / 1 / 1; phish-link-download: 1 (intended overlap) | 0 on 65 | PASS (PARTIAL: WORKAROUND) |
| T1505.003 Server_Software_Component-HTTP | 402 http_webshell_command | reimplementation (inert CGI shell) | webshell: 5 / 5 / 5 (3 requests + 2 id outputs) | 0 on 66 | PASS (PARTIAL: WORKAROUND) |

**Total: 8 rules (ids 395–402), all RESULT PASS; no capture left without a rule.** Rule 398 was re-run (main matrix and profiles, RESULT PASS) after adding the RFC 5321 reply text "mailbox unavailable" to its rejection matcher. `check_attack_signal.py --report rulegen/mmt-G2.md --rule` (all 8 rules): **RESULT PASS** (`lab/mmt/G2/check_attack_signal.txt`). FPR per engine on the lab negatives: **0 false alerts on every negative trace for every rule**: 0/527 rule-trace pairs (66 negatives per rule, 65 for 401 because phish-link-download is an intended overlap). Four of the 66 are pcapng/checksum-bad copies of two benign traces, and most negatives carry no SMTP or clear-text HTTP, so the meaningful denominators are smaller. Counted with tshark: **SMTP rules (395, 396, 398, 399): 0/7 SMTP-bearing negatives** (benign-mail, the 3 other G2 SMTP traces, smtp-lookalike, and the 2 benign-mail profile copies). **HTTP rules (397, 400, 402): 0/20 HTTP-bearing negatives; 401: 0/19** (browser-cdn-burst, win-keepalive, loic benign/http/tcp, caldera-http x2, g3-http-c2 x6, the other G2 HTTP traces, http-lookalike, and the 2 benign-browse profile copies). Intended cross-fires: 401 on phish-link-download (the phishing payload is also an exe download). No other rule alerted on any trace except its own attack trace.

**Capture profiles:** each rule was re-run on the lab builder's `pcapng` and `checksum-bad` copies of its attack trace and of the same-protocol benign trace: the verdict did not change (MMT has no checksum switch; the bad checksums did not change any verdict).

**Candidates (Step 5/6):**
- 398: candidate A (rejections only, 3 in 60 s) and candidate B (abandoned probes only, 5 in 60 s) both PASS alone (lab: 5 rejections, 10 abandoned probes). Kept the OR of both. A misses a catch-all server that answers 250 to every RCPT; B misses a prober that sends DATA. Logs: `test-logs/cand-398.*.log`, files in `candidates/`.
- 399: candidate C, threshold 10 per mailbox per 60 s, FAILS on `smtp-lookalike.pcap` (10 legitimate digests to one mailbox). This sets the floor; the kept threshold of 30 has a 3x margin over that look-alike and a 3x margin under the lab flood (100 in 4.5 s).

## How the attack works and how the rule detects it

### Rule 395 — Internal spearphishing over SMTP (T1534)

**Attack.** The attacker first takes over one mailbox in the organisation. From it, they send a colleague in the same domain a message through the internal mail server. The message urges the colleague to follow a link to a fake login page (here `http://198.51.100.20/owa/login`) or to a payload. The trusted internal sender makes the lure more convincing than outside mail.

**Signal.** SMTP, client to server, one session (client address and port). The envelope `MAIL FROM` domain equals the `RCPT TO` domain, so the mail is internal to internal. The message text then carries an `http://` or `https://` link whose host is a bare IPv4 address, or whose path contains a sign-in word: login, logon, signin, sign-in, verify, password, /owa, webmail, sso, /auth or account. This is distinctive because colleagues' mail seldom links to a raw IP address or to a sign-in page. That combination is the credential-harvest pattern ATT&CK describes for T1534.

**Rule logic.** One delay-0 event gated on `smtp.packet_count`. An `em_` function reads the command lines of `tcp.p_payload` and keeps a per-session slot (2048 slots, 600 s TTL) holding a hash of the sender domain and an internal flag. On that session's later client packets (the DATA body), it scans for links. The rule alerts once per session. Event 2 adds the address pair.

**Look-alikes.** Internal mail with ordinary intranet links (`smtp-lookalike.pcap`: wiki and handbook links) stays silent. It would alert on a genuine internal mail that links to a real internal login portal or to a bare-IP intranet server. That case cannot be told apart on the wire.

**Evasions.** A base64-encoded body or an HTML-only part whose URL is split by quoted-printable soft breaks hides the link. So does a shortener or lookalike domain without a sign-in word in the path, a STARTTLS session, or a sender spoofed from an outside domain (that is not internal). A first DATA segment that falls before the RCPT, which never happens in valid SMTP, would also be missed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1534/ — internal spearphishing from a compromised account, links to sites that mimic login interfaces
- Detection: https://attack.mitre.org/techniques/T1534/ — DET0054: internal mail from a compromised account with links that lead to credential harvesting

**References.**
- ATT&CK: T1534 https://attack.mitre.org/techniques/T1534/ — Internal Spearphishing; T1566.002 https://attack.mitre.org/techniques/T1566/002/ — Phishing: Spearphishing Link
- CAPEC: CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: attack.mitre.org T1534 page, lab README (no exploited vulnerability)

### Rule 396 — Spearphishing attachment over SMTP (T1566.001)

**Attack.** The attacker mails the victim a file attachment, typically a macro-enabled Office document (here `invoice-884213.docm`, type `application/vnd.ms-word.document.macroEnabled.12`) or an executable or script. When the user opens it, the attacker's code runs.

**Signal.** SMTP, client to server. A MIME part header in the message has a `filename=` or `name=` parameter (RFC 2231 `*=` forms included) ending in a macro-enabled Office extension: docm, dotm, xlsm, xltm, xlam, xlsb, pptm, potm, ppam, ppsm or sldm. An executable or script extension also matches: exe, scr, pif, bat, cmd, js, jse, vbs, vbe, wsf, wsh, hta, lnk, iso, img, vhd, msi, dll, ps1, jar or cpl. So does a content type containing `macroEnabled.`. This is distinctive because business mail carries pdf, docx, xlsx and images. Macro documents and executables in mail are the delivery vehicle this technique describes and the long-standing GPL SMTP bad-attachment signature target.

**Rule logic.** One delay-0 event gated on `smtp.packet_count`. An `em_` function makes a bounded scan of `tcp.p_payload` for the parameter or the macroEnabled type and checks the last extension of the value. Event 2 adds the address pair.

**Look-alikes.** pdf and docx attachments (`smtp-lookalike.pcap`) stay silent. A legitimate macro workbook (xlsm) sent between finance staff, or IT mailing an installer, would alert. Legacy .doc and .xls files are not matched, which keeps false alerts low.

**Evasions.** The rule misses legacy .doc/.xls with macros, archives (zip, 7z or password-protected zip holding the payload), a filename only inside the base64 body (no MIME parameter), RFC 2047 encoded-word filenames, a MIME header split across TCP segments, and STARTTLS.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/001/ — spearphishing attachments: Office documents, executables, PDFs, archives
- Attack: https://svn.apache.org/repos/asf/httpd/httpd/trunk/docs/conf/mime.types — the macroenabled.12 media types and their extensions
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-smtp.rules — sid 2100721 GPL SMTP bad file attachment: Content-Disposition filename with an executable extension

**References.**
- ATT&CK: T1566.001 https://attack.mitre.org/techniques/T1566/001/ — Phishing: Spearphishing Attachment
- CAPEC: CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: attack.mitre.org T1566.001 page, lab README (the attachment is an inert stand-in, no exploited CVE)

### Rule 397 — Spearphishing link download with a double extension (T1566.002)

**Attack.** The victim clicks a link in a phishing mail. It opens a cloned login page (SEToolkit site clone), which offers a "document" that is really an executable named with two extensions, here `/invoice.pdf.exe`. Running it opens a session for the attacker (Metasploit). The capture's protocol column is "-"; the wire step a network rule can see is the HTTP fetch of the payload, so the rule targets HTTP (assumption).

**Signal.** HTTP request, client to server. The URI path, before any query, ends in a document or media extension (pdf, doc, docx, xls, xlsx, ppt, pptx, rtf, txt, csv, odt, jpg, jpeg, png, gif, bmp, mp3, mp4, avi, zip, rar) followed by an executable or script extension (exe, scr, pif, com, bat, cmd, js, jse, vbs, vbe, wsf, hta, msi, lnk, ps1, jar, cpl, dll). This is distinctive because legitimate sites do not name downloads so that the visible extension hides an executable. It is the masquerade ATT&CK lists as T1036.007.

**Rule logic.** One delay-0 event on the dissected `http.uri`. An `em_` function finds the last two extensions of the last path segment and checks both lists. Event 2 adds the address pair.

**Look-alikes.** `report.2026.pdf`, `archive.tar.gz` and `jquery.min.js` (`http-lookalike.pcap`) stay silent. A real file named like `notes.txt.js` in a web app would alert. html/htm were removed from the first-extension list so that framework names such as `template.html.js` do not match.

**Evasions.** The rule misses a payload with a single extension (setup.exe), a name carried only in `Content-Disposition`, a percent-encoded dot, RTLO Unicode tricks, HTTPS, and payloads delivered by a script stager (web_delivery) instead of a file download. Rule 401 covers the single-extension exe download as a class signal.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/002/ — links that download applications, documents or executables
- Attack: https://attack.mitre.org/techniques/T1036/007/ — double file extension masquerading (File.txt.exe)
- Detection: https://attack.mitre.org/techniques/T1036/007/ — DET0366: benign-looking first extension followed by a dangerous second extension

**References.**
- ATT&CK: T1566.002 https://attack.mitre.org/techniques/T1566/002/ — Phishing: Spearphishing Link; T1036.007 https://attack.mitre.org/techniques/T1036/007/ — Masquerading: Double File Extension
- CAPEC: CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: attack.mitre.org T1566.002 and T1036.007 pages, lab README

### Rule 398 — SMTP mailbox enumeration (T1589.002)

**Attack.** An email verifier (bulk-email-verifier, or a theHarvester-style SMTP check) connects to the target mail server. It probes candidate mailboxes with `MAIL FROM` and `RCPT TO`, then aborts each transaction with `RSET` before `DATA`, or uses VRFY/EXPN. The 250 (exists) or 550 (unknown) answer tells it which addresses are valid for later phishing.

**Signal.** SMTP on one server-client pair, within 60 s, either of two counts. The first is 3 recipient rejections from the server: reply 550, 551 or 553 whose text has an enhanced code `5.1.x` (RFC 3463 bad destination mailbox), user-unknown wording, or the RFC 5321 text "mailbox unavailable". The second is 5 probes that never reach DATA: RCPT TO recipients abandoned by RSET or QUIT, plus each VRFY or EXPN. This is distinctive because a real sender delivers what it addresses. It reaches DATA after its RCPTs and rarely hits several unknown users in a minute.

**Rule logic.** One delay-0 event gated on `smtp.packet_count`. An `em_` function classifies the packet as a server reply (3-digit code) or a client command, scans every line, and updates a 4-way hashed per-pair slot (4096 slots, 60 s tumbling window from the first event). It alerts once per pair and window when either count is reached (`MMT_SEC_SMTPENUM_REJECTS` / `MMT_SEC_SMTPENUM_PROBES` override 3 / 5; the shim does not pass the environment, so only the defaults were tested).

**Look-alikes.** A mail to three recipients with one typo (one rejection) and two RCPT-then-QUIT sender-verification callouts (2 probes) stay silent (`smtp-lookalike.pcap`). A mailing-list server delivering to many stale addresses on one server, or a busy MTA doing recipient verification callouts, could reach the thresholds.

**Evasions.** Probing slower than 3 rejections or 5 probes a minute, spreading probes over many source addresses, a catch-all server that accepts every RCPT (no rejections) together with a prober that sends DATA, STARTTLS before probing, and enumeration through other services (Office 365 GetCredentialType, autodiscover, web search) all evade it. The capture's tool theHarvester mostly gathers addresses from public sources, which no network rule sees.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1589/002/ — gathering email addresses, including probing services that reveal valid users
- Attack: https://nmap.org/nsedoc/scripts/smtp-enum-users.html — SMTP user enumeration with RCPT TO, VRFY and EXPN
- Attack: https://www.rfc-editor.org/rfc/rfc3463.txt — enhanced status code X.1.1 bad destination mailbox address
- Detection: https://attack.mitre.org/techniques/T1589/002/ — DET0814: monitor network traffic for probing of email addresses

**References.**
- ATT&CK: T1589.002 https://attack.mitre.org/techniques/T1589/002/ — Gather Victim Identity Information: Email Addresses
- CAPEC: none found — searched: fetch_intel T1589.002 --capec (only the Pretexting pattern, number 407, via parent T1589, which does not describe SMTP probing)
- CVE: none found — searched: attack.mitre.org T1589.002 page, nmap smtp-enum-users page (protocol behaviour, no vulnerability)

### Rule 399 — Email bombing of one mailbox (T1667)

**Attack.** The attacker floods one mailbox with hundreds of messages in quick succession (here swaks in a loop: 100 messages to alice in 4.5 s) to bury legitimate mail and disrupt the user. It is often a lead-in to a fake help-desk call. The capture's protocol column says TCP, so the rule does not depend on SMTP classification or port 25 (assumption: the bytes on the wire are SMTP).

**Signal.** TCP payload carrying SMTP commands, client to server: RCPT TO lines naming the same mailbox on the same server, 30 of them within 60 s, whatever the sending client, source address or port. This is distinctive because a mailbox normally receives a few messages a minute. One recipient addressed 30 times in a minute is the abnormal inbound volume to a single mailbox that ATT&CK names as the email-bombing tell.

**Rule logic.** One delay-0 event on `tcp.p_payload` (payloads of 10 to 8192 bytes). An `em_` function finds RCPT TO at any line start (pipelining-safe), hashes the lowercased address, and counts per (server IPv4, mailbox) in a 4-way hashed table (4096 slots, 60 s tumbling window). It alerts once per mailbox and window (`MMT_SEC_MAILBOMB_COUNT` overrides 30).

**Look-alikes.** 10 digest mails to one mailbox in a few seconds stay silent (`smtp-lookalike.pcap`); the threshold-10 candidate alerts on it, so 30 is a deliberate margin. A monitoring system or a mail loop sending 30 or more messages a minute to one address would alert. That is arguably worth an alert anyway.

**Evasions.** The rule misses a flood slower than 30 messages a minute per mailbox, a flood spread over many recipient aliases, a flood relayed through third-party list sign-ups (the mail then arrives from many legitimate list servers, still to one mailbox, so it is caught only if the rate is reached at this server), STARTTLS or SMTPS, and BDAT/CHUNKING does not matter (it keys on RCPT).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1667/ — hundreds or thousands of emails in quick succession to a targeted address
- Attack: https://jetmore.org/john/code/swaks/ — swaks, the scriptable transaction-oriented SMTP tool used for the flood
- Detection: https://attack.mitre.org/techniques/T1667/ — DET0355: abnormally high volume of inbound messages to a single mailbox within a short time window

**References.**
- ATT&CK: T1667 https://attack.mitre.org/techniques/T1667/ — Email Bombing
- CAPEC: none found — searched: fetch_intel T1667 --capec (no pattern maps to T1667)
- CVE: none found — searched: attack.mitre.org T1667 page (a volume attack, no vulnerability)

### Rule 400 — Drive-by delivery of an HTML Application (T1189, T1218.005)

**Attack.** A page the victim browses to (here a "Flash Player Update" lure) serves an `.hta` file. Windows runs HTAs with mshta.exe as fully trusted applications outside the browser's security model, so the embedded VBScript (`CreateObject("WScript.Shell")`) can run commands. The lab reproduces the documented HTA markers of the Shadyantra "HTML Compiler" exploit; Shadyantra's repository could not be fetched.

**Signal.** HTTP. The main signal, server to client, is a response whose `Content-Type` is `application/hta`, or HTTP content containing the tag `<hta:application`. As corroboration, client to server, a request line whose path ends in `.hta`. This is distinctive because HTAs are a legacy Windows-only executable format that ordinary sites do not serve. The `hta:application` element is what makes a file an HTA rather than a web page.

**Rule logic.** One delay-0 event gated on `http.packet_count`. An `em_` function checks the request line for a `.hta` path, then makes a bounded scan of `tcp.p_payload` for the tag or a `Content-Type: application/hta` header line. It alerts per matching packet (2 in the lab: request and response). Event 2 adds the address pair.

**Look-alikes.** Ordinary HTML, CSS and JS browsing (benign-browse, http-lookalike, browser-cdn-burst) stays silent. A legacy intranet that still distributes HTA tools would alert.

**Evasions.** HTTPS; an HTA served as `text/html` or `application/octet-stream` whose tag falls in a later TCP segment than the scan sees (the scan covers every HTTP-classified segment, so a tag split across a segment boundary is the miss); a gzip-encoded response; and mshta launched with an inline `vbscript:`/`javascript:` URL or a `.sct` scriptlet instead of an HTA file.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — exploit or payload delivered to a browser from a visited site
- Attack: https://learn.microsoft.com/en-us/previous-versions/ms536496(v=vs.85) — HTAs run as trusted applications; the .hta extension and the HTA:APPLICATION tag
- Detection: https://attack.mitre.org/techniques/T1218/005/ — DET0506: mshta executing remote HTA or script content retrieved over the network

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise; T1218.005 https://attack.mitre.org/techniques/T1218/005/ — System Binary Proxy Execution: Mshta
- CAPEC: none found — searched: fetch_intel T1189 and T1218.005 --capec (no pattern maps)
- CVE: none found — searched: attack.mitre.org T1189 and T1218.005 pages, Microsoft HTA page (HTA abuse is by design, no CVE)

### Rule 401 — Executable download over HTTP, drive-by payload (T1189)

**Attack.** A page the victim browses to pushes a Windows executable: here `download.html` sends a meta refresh to `/payload.exe`, served as `application/x-msdownload`. The browser downloads it, and the user or an exploit runs it. The lab payload is an inert `MZ` stub.

**Signal.** HTTP, server to client. A 200 or 206 response whose body starts with the DOS/PE magic `MZ` immediately after the `\r\n\r\n` header end, in the segment that carries the status line. This is a **class signal**: it flags any Windows executable fetched over clear-text HTTP, so legitimate software downloads match too. It is distinctive because user browsing traffic is HTML, scripts, styles and media; a raw PE body over unencrypted HTTP is uncommon and is the payload step of a drive-by download. Content-Type is not used as a trigger.

**Rule logic.** One delay-0 event on `tcp.p_payload` (payload over 16 bytes). An `em_` function checks the status line, finds the header end within 8 KB, and tests the next two bytes. Event 2 adds the address pair.

**Look-alikes.** Browsing, pdf and archive requests (404 here), CDN bursts and the batch-2 LOIC HTTP traces stay silent. It **will** alert on legitimate clear-text downloads of installers and on Windows Update payloads served over HTTP. That is the cost of a class signal; rule 397 and the HTA rule 400 are the specific ones.

**Evasions.** HTTPS; a payload inside a zip or ISO; an encoded or XOR-ed stub dropped by script; headers and body split into separate segments (the first body segment then has no status line); chunked encoding with a chunk-size line before `MZ`; and gzip content-encoding.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — drive-by delivery to the browser, then download and execution of a payload
- Attack: https://svn.apache.org/repos/asf/httpd/httpd/trunk/docs/conf/mime.types — application/x-msdownload for exe, dll, msi
- Detection: https://attack.mitre.org/techniques/T1189/ — DET0176: suspicious external resource fetches followed by unexpected file drops

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise
- CAPEC: none found — searched: fetch_intel T1189 --capec (no pattern maps)
- CVE: none found — searched: attack.mitre.org T1189 page, lab README

### Rule 402 — Web shell command execution (T1505.003)

**Attack.** The attacker plants a server-side script on a web server (here an inert CGI `/cgi-bin/shell.cgi`) and drives it over HTTP. Commands go in a request parameter (`?cmd=id`, `?cmd=whoami`, POST `cmd=cat%20/etc/passwd`) and the output comes back in the response (`uid=0(root) gid=0(root) groups=0(root)`). Metasploit is the dataset's tool; the lab reproduces the generic command-web-shell wire pattern.

**Signal.** HTTP, both directions. Client to server: a query string or form body with a parameter cmd, exec, command, execute or shell, preceded by `?`, `&` or a line start, whose value starts with a common system command (id, whoami, uname, hostname, cat, ls, dir, pwd, ifconfig, ipconfig, netstat, ps, tasklist, systeminfo, net, wget, curl, powershell, bash, sh, nc). Server to client: id(1) output `uid=N(name) gid=N(name)`. This is distinctive because web applications do not take shell commands as parameters and pages do not print id output; both are the remote-command pattern of a web shell. The id output is the classic "id check returned root" network IOC.

**Rule logic.** One delay-0 event gated on `http.packet_count`. An `em_` function makes a bounded scan of `tcp.p_payload` for either form and alerts per matching packet (5 in the lab: 3 requests, 2 responses). Event 2 adds the address pair.

**Look-alikes.** `?q=id&cmd=search` (search is not a command word), `?command=status` and a POST mentioning ls inside a comment field stay silent (`http-lookalike.pcap`). A legitimate admin or monitoring tool that passes `cmd=ps` to a CGI, or a documentation page printing id output, would alert.

**Evasions.** HTTPS; commands base64 or otherwise encoded (China Chopper style), sent in a header or cookie, or under an unusual parameter name; Meterpreter sessions after the shell is planted (not HTTP); and commands outside the list. Output other than id is not matched.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1505/003/ — a web script on an accessible server giving the attacker a command-line interface
- Attack: https://capec.mitre.org/data/definitions/650.html — upload a web shell to a web server
- Detection: https://www.snort.org/rule_docs/1-498 — INDICATOR-COMPROMISE id check returned root: uid=0(root) in network traffic
- Detection: https://raw.githubusercontent.com/nsacyber/Mitigating-Web-Shells/master/README.md — network artifacts of web shell access (uncommon user agents, signatures)

**References.**
- ATT&CK: T1505.003 https://attack.mitre.org/techniques/T1505/003/ — Server Software Component: Web Shell
- CAPEC: CAPEC-650 https://capec.mitre.org/data/definitions/650.html — Upload a Web Shell to a Web Server
- CVE: none found — searched: attack.mitre.org T1505.003 page, CAPEC-650 page, lab README (no specific vulnerability)

## No-rule captures

None. Every G2 capture has a rule. Rule 401 is a class signal (any clear-text executable download), named as such; it is not a presence-only rule.

## DPI gap / workaround

- **smtp:** `dpi-lookup proto smtp` lists only generic attributes (`p_hdr`, `p_data`, `p_payload`, `packet_count`, ...), with no command, reply code, MAIL FROM, RCPT TO or attachment field. Rules 395, 396 and 398 gate on `smtp.packet_count` and parse `tcp.p_payload`. Rule 399 parses `tcp.p_payload` without the gate, because the capture's protocol column says TCP. The smtp classification starts after the banner and EHLO (2 of 13 payload packets unclassified), which none of the gated rules needs.
- **http:** `http.data` was never extracted (probe count 0) and there is no status-code attribute, so the body checks in 400, 401 and 402 read `tcp.p_payload`. 397 uses the dissected `http.uri` only.
- Request note (not filed; unattended): `lab/mmt/G2/dpi-request-smtp-http-fields.md`.

## Exact test commands (on the DGX)

```bash
ssh dgx-spark-remote
. ~/experiments/attack-us26-b3/bin/env.sh
cd ~/experiments/attack-us26-b3/rulegen/mmt-G2          # rules/ = copy of mmt-rules/395..402
dpi-lookup check ip.src ip.dst tcp.src_port tcp.dest_port meta.utime http.packet_count smtp.packet_count tcp.p_payload tcp.payload_len http.uri
$SRG/skills/mmt-rule-generator/scripts/probe_attrs.sh pcap/internal-phish.pcap smtp.p_payload smtp.packet_count tcp.p_payload tcp.payload_len
./run.sh 395 $B3/traces/smtp-delivery/internal-phish.pcap      # = mmt-test-rule --attack <trace> --benign <every other trace in benign.list>
./run.sh 401 $B3/traces/http-delivery/driveby-exe-download.pcap $B3/traces/http-delivery/phish-link-download.pcap
# profiles and look-alikes (second run per rule)
mmt-test-rule --rule rules/395.*.xml --id 395 --attack $B3/traces/smtp-delivery/profiles/pcapng/internal-phish.pcapng \
  --attack $B3/traces/smtp-delivery/profiles/checksum-bad/internal-phish.pcap --benign lookalike/smtp-lookalike.pcap \
  --benign lookalike/http-lookalike.pcap --benign <benign-mail / benign-browse pcapng and checksum-bad copies>
bash lookalike/harness.sh                                  # rebuilds the two look-alike captures
```
Logs: `lab/mmt/G2/test-logs/<id>.log` (main matrix), `<id>.p2.log` (profiles + look-alikes), `cand-*.log` (candidates).

## Deviations

- **No git, so skill Repo Sync, Step 7 (`check/` integration, regression) and Step 9 (PR) were not run.** The orchestrator commits. Exception, disclosed: one read-only `git log --oneline -1` in the DGX clone `$SRG` while checking its commit (no state change).
- **DPI request** written as a lab note (`lab/mmt/G2/dpi-request-smtp-http-fields.md`, batch-2 precedent), not as `docs/dpi-requests/<id>.md` in the `assets/dpi-request-template.md` format; not filed (unattended).
- **MMT container label:** the shared shim labels its engine containers `attack-us26-b2=mmt`, and I could not relabel them without editing the shared shim. My own tshark and lab containers carry `attack-us26-b3-mmt-g2`. At most 3 concurrent containers.
- **`--valgrind` UNTESTED** (the shim wraps the docker client). **Env thresholds** cannot be passed through the shim; only the defaults were tested.
- **`test_rule.sh --profiles` not used:** the lab builder's profiles sit in `traces/<lab>/profiles/`, not a cyberlab `out/profiles/`. The pcapng and checksum-bad copies were passed by hand as `--attack`/`--benign` instead.
- **Look-alike lab** built with plain `docker run` on the G2 lab-builder images, not `cyberlab run`, to stay within 3 containers and reuse the pinned images.
- **T1566.002** (protocol "-") is targeted at the HTTP payload fetch; the phishing mail itself is covered by 395/396. **T1667** (protocol TCP) is not gated on SMTP classification or port.
- Rule header `Evidence:` lines cite the shared lab traces (`lab/shared/G2/traces/`) rather than copies under `lab/mmt/G2/`. Only the look-alike captures are new.

## Files

- Rules: `examples/2026-12-06-attack-us26-batch3/mmt-rules/{395..402}.*.xml`
- Lab: `examples/2026-12-06-attack-us26-batch3/lab/mmt/G2/`: `lookalike/` (harness, generator scripts, 2 pcaps, SHA256SUMS), `test-logs/`, `candidates/`, `run.sh`, `benign.list`, `dpi-request-smtp-http-fields.md`.
