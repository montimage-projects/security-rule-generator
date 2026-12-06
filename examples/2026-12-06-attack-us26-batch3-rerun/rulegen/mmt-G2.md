# mmt-G2 — US26 batch-3 re-run, group G2 (email and web delivery), MMT-Security rules

Result: **PARTIAL — lab gate PASS** (12 rules, ids 615–626, all 8 G2 captures covered; PARTIAL only because the skill's COMPLETE needs `check/` registration and regression, skipped in this benchmark mode, and rule 626 is tested on a crafted trace only; all 8 G2 captures covered; every rule `RESULT PASS` on its lab attack trace (626: crafted trace), its mission benign trace and the attached default benign scenarios; capture profiles PASS). Not a claim about the US26 captures: never opened.

- Rules: `examples/2026-12-06-attack-us26-batch3-rerun/mmt-rules/615…626.*.xml` (one property per file).
- Engine: MMT-Security 1.2.20 + MMT-DPI 1.10.3 (6a0afb46), image `us26-improve/mmt-plugins:dev` with the SMTP_EXAMPLE example plugin (proto 994), run through the shim `mmt-test-rule` (= `skills/mmt-rule-generator/scripts/test_rule.sh`, SRG checkout `b2b91ce`) on the DGX, every container labelled `attack-us26-b3r-mmt-g2=1` (+ `security-rule-generator.skill=mmt-rule-generator`), cap `SRG_MAX_CONTAINERS=3`.
- Skill: `skills/mmt-rule-generator` v1.18.0 of this re-run checkout, run unattended (design choices taken by the writer and recorded below; no questions asked, no PR, no issue).
- DGX work dir: `~/experiments/attack-us26-b3r/rulegen/mmt-G2/` (rules, candidates, `logs/gate-*.log`, `logs/xneg-*.log`, `logs/prof-*.log`, `logs/cand-*.log`).

## Fairness statement

- **Given:** the 8 G2 technique ids and capture metadata lines of the task (group, capture, tactic, technique, sub, origin, attack, protocol, tool).
- **Looked at:** the improved skill (SKILL.md, references attack-signal, lab-traffic, rule-syntax, final-report), the G2 lab README (`lab/shared/G2/README.md`), the G2 lab traces and their `out/` copies and capture profiles on the DGX, the default benign set (8 benign-noise + 4 look-alike scenarios, look-alike `http-exe-download.md`), other groups' batch-3 lab traces and batch-2 refresh traces as extra negatives (replayed only, alert counts), the SMTP example plugin model `plugin.yaml`, two earlier non-batch-3 example rules for syntax (`examples/2026-11-26-secrulegen-ftp-password-guessing/rules/230.ftp_password_guessing.xml`, `examples/2026-11-18-suricata-to-mmt-et-crimscanner-ua/rules/230.et_crimscanner_ua.xml`), and web pages fetched in this run (cited per rule).
- **Not touched:** `~/datasets/`, any US26 or CSE-CIC-IDS2018 pcap/CSV, the paper's per-technique results, every earlier batch-3 rule/report/result (`examples/2026-12-06-attack-us26-batch3/{rules,mmt-rules,rules-suricata,rulegen,evidence,report.md}`, `examples/2026-12-06-engine-limits-us26/`, the plugin generator's `docs/use-cases/us26-batch3/`), GitHub issues.
- **Incidents (disclosed):** (1) two recursive `grep -rl` searches over `examples/` (looking for `<operator` syntax examples) traversed the forbidden batch-3 folders; their output was filtered with `grep -v attack-us26-batch3/` so no file name or content from there was shown; explicit paths were used afterwards. (2) One `xmllint --noout 6*.xml` glob in the shared `mmt-rules/` folder parsed other writers' rule files of this re-run (600–605, 630–658); only their file names and "ok" were printed, no content was read or used.

## Lab method and provenance

All attack and mission-benign traces are the batch-3 G2 lab captures (unchanged), on the DGX at `~/experiments/attack-us26-b3/traces/{smtp-delivery,http-delivery}/`, manifest `G2-MANIFEST.tsv`; profile copies in `~/experiments/attack-us26-b3/labs/G2/<lab>/out/profiles/`. One extra trace was written for rule 626: `lab/mmt/G2/shadyantra-landing.pcap` (**crafted**, 8 frames, sha256 cbb4707b5081, generator `lab/mmt/G2/gen_shadyantra_landing.py`, pure stdlib, `SHA256SUMS` beside it): one GET of `/shadyantra/exploitselector.php` and an inert HTML reply. No lab capture of the real kit exists (Shadyantra needs PHP + MySQL and operator-supplied exploit pages).

| Trace | Provenance | sha256 (12) | Packets | Role |
|---|---|---|---|---|
| smtp-delivery/internal-phish.pcap | lab capture, real (Postfix 3.7.11 + swaks) | 7d0f43497743 | 21 | attack T1534 |
| smtp-delivery/phish-attachment.pcap | lab capture, real (swaks, inert .docm) | b710e72a1cce | 21 | attack T1566.001 |
| smtp-delivery/email-enum.pcap | lab capture, reimplementation (RCPT probing; real Postfix 550 oracle) | 3f2086465fb8 | 105 | attack T1589.002 |
| smtp-delivery/email-bomb.pcap | lab capture, real (swaks, 100 messages) | 10a3b44d2653 | 2101 | attack T1667 |
| smtp-delivery/benign-mail.pcap | lab capture, real | 06113223183b | 21 | mission benign (SMTP rules) |
| http-delivery/driveby-html-compiler.pcap | lab capture, reimplementation (Apache 2.4.71, inert HTA) | ec8dab1e71c2 | 20 | attack T1189-HTTP1 |
| http-delivery/driveby-exe-download.pcap | lab capture, reimplementation (inert MZ stub) | 72ef31fb551d | 20 | attack T1189-HTTP2 |
| http-delivery/phish-link-download.pcap | lab capture, reimplementation (inert MZ stub) | 3fc39a345ab9 | 20 | attack T1566.002 |
| http-delivery/webshell.pcap | lab capture, reimplementation (inert CGI) | e4b3625213be | 28 | attack T1505.003 |
| http-delivery/benign-browse.pcap | lab capture, real (curl) | 961e9ecc056c | 30 | mission benign (HTTP rules) |

Default benign set (all lab captures; benign-noise in `~/experiments/attack-us26-b2/refresh/traces/benign-noise/`, look-alikes in `~/experiments/attack-us26-b3r/traces/benign-lookalikes/`, origin `lab capture` in their provenance.json; HOME_NET 198.51.100.160/28 where relevant — none of these rules uses HOME_NET):

| Scenario | sha256 (12) | Packets | Attached to | Excluded (informational) |
|---|---|---|---|---|
| browser-cdn-burst | 78de9bf19e02 | 190 | all but 618 | 618 (connection-rate rule; table row "connection rates"): 0 alerts |
| dns | 1d113e5ef945 | 20 | all | — |
| internet-scan | 9d7d5bc3b8e4 | 45 | all | — |
| rdp | c78cfbf63541 | 30 | all | — |
| smb | c92490b5f4f9 | 42 | all | — |
| tls-retry-reset | b1d3d022d854 | 36 | all | — |
| tls-retry-reset-nat | 9ca2a98ae898 | 180 | all | — |
| win-keepalive | 147da406c508 | 74 | all | — |
| dns-cdn | 2c8715dff03d | 24 | all | — |
| rdp-tls | a049bfbd09f0 | 70 | all | — |
| tls-nosni | 1be8ccb3501b | 45 | all | — |
| http-exe-download | 6ca344f31951 | 30 | all but the policy rules 616, 620, 622 | 616: 0, 620: 0, 622: **2** (base rate, by design) |

Extra negatives (informational, `logs/xneg-*.log`): every rule (626 included) was replayed on 89 traces — all G2 modes, all other batch-3 lab traces (G1 samba-ad, G3 http-c2/tls-c2/faketls/xmrig, G4 dns/ftp/ncexfil/scan/snmp/ssh/tftp, caldera-http), batch-2 refresh samba-ad, forced-auth and loic, and the 12 default scenarios. Each rule alerted **only on its own attack trace(s)**; the single extra hit is 622 on `http-exe-download` (2, the policy base rate).

## Per-technique results

| Capture | Rule(s) | Strength | Attack alerts | Mission benign | 12 default scenarios | Extra negatives (89) | Profiles (checksum-bad, pcapng) | Gate |
|---|---|---|---|---|---|---|---|---|
| T1534-Internal_Spear-phishing-SMTP | 615 | heuristic | internal-phish 1 | benign-mail 0 | 0 on all 12 | only internal-phish | same verdicts | PASS |
| T1566.001-Phishing-SMTP | 616 | policy; class file-download-policy | phish-attachment 1 | benign-mail 0 | 0 on 11 attached; http-exe-download 0 (informational) | only phish-attachment | same | PASS |
| T1566.002-Phishing | 623; also 622 | heuristic; class file-download-policy (623); policy (622) | phish-link-download 1 (623), 1 (622) | benign-browse 0 | 623: 0 on all 12; 622 see below | 623 only phish-link-download | same | PASS |
| T1589.002-Gather_Victim_Identity_Information-SMTP | 617 | threshold | email-enum 2 | benign-mail 0 | 0 on all 12 | only email-enum | same | PASS |
| T1667-Email_Bombing-TCP | 618 (TCP, primary); 619 (SMTP) | threshold | email-bomb 1 / 1 | benign-mail 0 / 0 | 618: 0 on 11 attached + browser-cdn-burst 0 (informational); 619: 0 on all 12 | only email-bomb | same | PASS |
| T1189-Drive-by_Compromise-HTTP1 | 620; 626 | policy; class file-download-policy (620); signature (626) | driveby-html-compiler 1 (620), 0 (626: the lab has no kit URL); shadyantra-landing (crafted) 1 (626) | benign-browse 0 | 0 on 11 attached; http-exe-download 0 (informational) | only driveby-html-compiler | same | PASS |
| T1189-Drive-by_Compromise-HTTP2 | 621; 622; 626 | heuristic; class file-download-policy (621); policy; class file-download-policy (622) | driveby-exe-download 1 / 1 | benign-browse 0 / 0 | 621: 0 on all 12; 622: 0 on 11 attached, http-exe-download 2 (informational base rate) | 621 only driveby-exe-download; 622 driveby-exe-download, phish-link-download, http-exe-download | same | PASS |
| T1505.003-Server_Software_Component-HTTP | 624; 625 | heuristic (624); signature (625) | webshell 3 / 2 | benign-browse 0 / 0 | 0 on all 12 | only webshell | same | PASS |

Threshold candidates (Step 5/6, `logs/cand-*.log`, same attack + benign + default-set gate):

| Rule | Kept | Candidates | Attack alerts | Benign alerts |
|---|---|---|---|---|
| 617 | 4 rejections / 60 s (2 alerts) | 3 / 60 s: 3 alerts; 5 / 120 s: 1 alert | all ≥ 1 | 0 everywhere |
| 618 | 50 SYN / 10 s (1) | 20 / 10 s: 1; 100 / 60 s: 1 | all ≥ 1 | 0 everywhere |
| 619 | 20 RCPT same recipient / 60 s (1) | 10 / 60 s: 1; 50 / 60 s: 1 | all ≥ 1 | 0 everywhere |

All pass, so the choice is by false-positive margin: 617 keeps 4 (3 is reached by one sender with a short stale list; 5 equals the lab count, no margin); 618 keeps 50/10 s (20/10 s is within reach of a busy relay opening parallel connections, 100/60 s detects a slow flood later); 619 keeps 20/60 s.

DPI feasibility: `dpi-lookup check` OK for every attribute used (SMTP_EXAMPLE.mail_from, rcpt_to, in_data, content_type, filename, reply_code, reply_to; http.p_data, http.p_data_len, http.uri; tcp.flags, tcp.dest_port, tcp.src_port, tcp.p_payload, tcp.payload_len; ip.src, ip.dst; meta.utime). `probe_attrs.sh` and a per-value probe (`probe_all.sh`) confirmed extraction on the lab traces, e.g. SMTP_EXAMPLE.content_type `application/vnd.ms-word.document.macroenabled.12`, filename `invoice-884213.docm`, in_data 1 on the content segment, http.content_type `application/hta` on the response. SUPPORTED for all; no WORKAROUND, no DPI request. mmt-dpi's own `smtp` protocol was not used (it exposes no field).

## Rules by strength

| Rule | Strength | Class | Look-alike scenarios | Look-alike estimate |
|---|---|---|---|---|
| 625 | signature | — | — (http-exe-download attached as --benign: 0) | — |
| 626 | signature | — | — (all 12 attached, 0) | — |
| 615 | heuristic | — | — (all 12 attached, 0) | internal mail with a link to a raw-IP host: printer, NAS and appliance notifications, IT messages linking an intranet IP; a few per week in an office of hundreds of users |
| 621 | heuristic | file-download-policy | http-exe-download: 0 alerts (--benign, gating) | vendor "your download will start" pages that meta-refresh to the installer: a handful of downloads per user per month on sites still serving installers over plain HTTP |
| 623 | heuristic | file-download-policy | http-exe-download: 0 alerts (--benign, gating) | legitimate files with a dotted name ending in a decoy then executable extension (report.pdf.exe from careless packaging): rare, well under one a day |
| 624 | heuristic | — | — (all 12 attached, 0) | web applications with a real parameter named cmd (some admin consoles, CGI gateways, router UIs): constant per such app, zero elsewhere |
| 617 | threshold | — | — (all 12 attached, 0) | a legitimate sender whose single message lists 4+ stale recipients of one domain, or a list server hitting removed accounts: a few per week on a mail gateway |
| 618 | threshold | — | — (11 attached, 0; browser-cdn-burst informational, 0) | a relay or bulk-mail host opening 50+ connections in 10 s to one mail server: newsletter and marketing senders without connection reuse, a few per day at a busy inbound gateway |
| 619 | threshold | — | — (all 12 attached, 0) | automated notifications (monitoring, ticketing) sending 20+ messages a minute to one mailbox: occasional alert storms |
| 616 | policy | file-download-policy | http-exe-download: 0 alerts (informational run; SMTP rule, HTTP scenario) | — |
| 620 | policy | file-download-policy | http-exe-download: 0 alerts (informational run) | — |
| 622 | policy | file-download-policy | http-exe-download: 2 alerts (informational run, base rate: every clear-text Windows executable download) | — |

## How the attack works and how the rule detects it

### Rule 615 — T1534 internal spear-phishing with a raw-IP link

**Attack.** An adversary who already controls one mailbox inside the organisation sends a phishing message to a colleague in the same mail domain, through the internal mail server, so it carries the trust of an internal sender. The message urges the recipient to follow a link to a credential-harvesting page or a payload host.

**Signal.** SMTP over TCP/25, client to server: within one SMTP transaction, MAIL FROM and RCPT TO share the same domain, and the message content (SMTP_EXAMPLE.in_data == 1) holds an http:// or https:// URL whose host is a dotted IPv4 literal. Distinctive because colleagues link to named intranet or SaaS hosts; a URL with a raw IP host is a long-standing phishing feature (UCI phishing-websites feature having_ip_address).

**Rule logic.** Three events in one THEN chain (window 300 s): event 1 MAIL FROM with a mailbox; event 2 RCPT TO in the same TCP session (ip.src and tcp.src_port back-referenced) whose domain equals the sender's (em_615_same_domain on SMTP_EXAMPLE.mail_from.1); event 3 a content segment of the same session where a bounded scan of tcp.p_payload finds an http(s) URL with an IPv4 host. Lab: 1 alert on internal-phish, 0 on benign-mail (same domain, no link).

**Look-alikes.** Internal notifications that link to a device by IP (printers, NAS, monitoring) match and are not told apart; mail between different domains, mail without links and links to named hosts do not match. All 12 default scenarios and 89 extra traces: 0 alerts.

**Evasions.** A link to a host name (a lookalike domain, a URL shortener, a compromised site), an HTML-encoded or quoted-printable URL, a link in an attachment, an encrypted session (STARTTLS) and a different sender domain (external spoof) are all missed. A URL split across two TCP segments can be missed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1534/ — internal spearphishing from a compromised internal account to other users of the organisation
- Detection: https://archive.ics.uci.edu/dataset/327/phishing+websites — the UCI phishing-websites dataset lists having_ip_address as a phishing URL feature; RFC 3986 section 3.2.2 (https://www.rfc-editor.org/rfc/rfc3986.txt) defines the IPv4address host form

**References.**
- ATT&CK: T1534 https://attack.mitre.org/techniques/T1534/ — Internal Spearphishing
- CVE: none found — searched: the ATT&CK technique pages fetched in this run (no CVE named; the behaviour exploits no vulnerability)

### Rule 616 — T1566.001 macro-enabled or executable attachment over SMTP

**Attack.** The adversary emails the victim a message with a malicious attachment, typically a macro-enabled Office document (.docm, .xlsm) or an executable or script file, and relies on the user opening it to run code.

**Signal.** SMTP over TCP/25, client to server, message content: a MIME part that names a file whose Content-Type ends in macroenabled.12 (the IANA-registered macro-enabled OOXML types) or whose file name ends in an executable extension Outlook blocks (.exe .scr .hta .js .jse .vbs .lnk .msi .ps1 .bat .iso). Policy signal: such an attachment is active content whenever it appears.

**Rule logic.** Two events, delay 0: event 1 em_616_risky(SMTP_EXAMPLE.content_type, SMTP_EXAMPLE.filename) (the plugin lower-cases the type and fills filename only for parts that name a file); event 2 prints the addresses. Lab: 1 alert on phish-attachment, 0 on benign-mail.

**Look-alikes.** Legitimate macro workbooks exchanged by finance teams and installers mailed by IT match by design (policy). Ordinary .docx/.xlsx/.pdf attachments do not.

**Evasions.** Legacy .doc/.xls with macros, archives (.zip, .7z) or password-protected containers, links instead of attachments (T1566.002), wrong declared MIME types with a harmless extension, and STARTTLS are missed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/001/ — spearphishing attachment: malicious Office documents, executables, archives
- Detection: https://support.microsoft.com/en-us/office/blocked-attachments-in-outlook-434752e1-02d3-4e90-9124-8b81e49a8519 — Outlook blocks executable and script attachment types (.exe, .hta, .js, .vbs, .lnk, .msi, .ps1, .iso ...) as a defence; IANA media types https://www.iana.org/assignments/media-types/media-types.txt list the macroEnabled.12 types

**References.**
- ATT&CK: T1566.001 https://attack.mitre.org/techniques/T1566/001/ — Phishing: Spearphishing Attachment
- CVE: none found — searched: the ATT&CK technique pages fetched in this run (no CVE named; the behaviour exploits no vulnerability)

### Rule 617 — T1589.002 SMTP recipient enumeration

**Attack.** The adversary validates guessed or harvested email addresses (theHarvester, bulk email verifiers, nmap smtp-enum-users) by connecting to the target mail server and issuing RCPT TO (or VRFY/EXPN) for each candidate, never sending a message. The server answers 250 for real mailboxes and 550 for unknown ones, which is the oracle.

**Signal.** SMTP over TCP/25, server to client: reply 550 (mailbox unavailable) to a RCPT, VRFY or EXPN command, 4 times from the same server to the same client within 60 s, across any number of sessions. Distinctive because a sender who mistypes gets one 550, not a burst.

**Rule logic.** Left-nested 4-event THEN chain (rule 230 pattern), delay 0+..60 s; events 2–4 back-reference ip.src.1/ip.dst.1 and check with em_617_within that they fall within 60 s of event 1. One alert per window of 4 rejections (email-enum, 5 rejections: 2 alerts). Candidates 3/60 s and 5/120 s were tested (3 and 1 alerts, 0 benign).

**Look-alikes.** A real sender whose message lists several stale recipients of one domain, and list servers hitting removed accounts, reach the threshold and are not told apart. Delivered mail with one bounce does not.

**Evasions.** Probing slower than 4 per minute, spreading probes over many source addresses, servers that accept all recipients (catch-all) or answer 252 to VRFY, enumeration through other channels (OSINT, Exchange autodiscover) and STARTTLS sessions are missed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1589/002/ — adversaries gather and validate victim email addresses
- Detection: https://nmap.org/nsedoc/scripts/smtp-enum-users.html — enumeration by RCPT, VRFY and EXPN and the server replies it reads; RFC 5321 https://www.rfc-editor.org/rfc/rfc5321.txt defines reply 550

**References.**
- ATT&CK: T1589.002 https://attack.mitre.org/techniques/T1589/002/ — Gather Victim Identity Information: Email Addresses
- CVE: none found — searched: the ATT&CK technique pages fetched in this run (no CVE named; the behaviour exploits no vulnerability)

### Rules 618 and 619 — T1667 email bombing

**Attack.** Email bombing floods a target mailbox or mail server with hundreds of messages in quick succession to bury legitimate mail or set up a follow-on vishing call. The lab bomber (swaks in a loop) opens a new TCP connection per message to the server's port 25 and addresses every message to the same recipient.

**Signal.** 618 (TCP, the capture's protocol column): TCP SYN (flags == 2) to port 25, 465 or 587, 50 attempts from the same client to the same server within 10 s; it also works for implicit TLS (465) and STARTTLS where content is hidden. 619 (SMTP content): RCPT TO for the same recipient from the same client to the same server 20 times within 60 s. Distinctive because MTAs deliver over few cached connections and send one copy per recipient.

**Rule logic.** Both are delay-0 two-event rules whose event 1 calls an em_ counter over meta.utime in a fixed 4096-slot table keyed by the IPv4 pair (618) or pair plus lower-cased recipient hash (619); the counter alerts once when it reaches the threshold inside the window and restarts after the window. Candidates 20/10 s, 100/60 s (618) and 10/60 s, 50/60 s (619) all detected the lab flood with 0 benign alerts.

**Look-alikes.** Bulk and newsletter senders without connection reuse (618) and monitoring alert storms to one mailbox (619) can reach the thresholds and are not told apart. Ordinary mail, list fan-out to many recipients and browser connection bursts (port 80/443) do not match.

**Evasions.** Distributed list bombing (many subscription sites each sending one confirmation, the real-world form described by ATT&CK) stays under per-pair thresholds and is missed by both; a single-host flood slower than the thresholds, or one connection carrying many messages (missed by 618, caught by 619 unless encrypted), is missed; IPv6 is not counted.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1667/ — email bombing: an overwhelming volume of messages to targeted addresses
- Detection: https://www.postfix.org/postconf.5.html#smtpd_client_connection_rate_limit — Postfix limits per-client connection, message and recipient rates (smtpd_client_connection_rate_limit, smtpd_client_message_rate_limit) as the server-side defence against such floods

**References.**
- ATT&CK: T1667 https://attack.mitre.org/techniques/T1667/ — Email Bombing
- CVE: none found — searched: the ATT&CK technique pages fetched in this run (no CVE named; the behaviour exploits no vulnerability)

### Rule 620 — T1189 drive-by HTA delivery (HTML Exploit I)

**Attack.** A drive-by page offers the visitor an HTML Application (.hta). When the user opens it, mshta.exe runs its embedded VBScript/JScript with full user rights outside the browser sandbox (the lab HTA creates a WScript.Shell object).

**Signal.** HTTP, server to client: a response with Content-Type: application/hta, or any non-request HTTP segment carrying the <hta:application element. Microsoft documents that servers must send application/hta for the browser to treat a response as an HTA; web pages never need it.

**Rule logic.** Two events, delay 0: event 1 em_620_hta(http.p_data, http.p_data_len) skips requests, matches the hta:application tag anywhere (case-insensitive) or the Content-Type header value application/hta inside the response headers; event 2 prints the addresses. Lab: 1 alert on driveby-html-compiler, 0 on benign-browse.

**Look-alikes.** Intranet HTA tools deployed from a web server match by design (policy). Ordinary HTML, JavaScript and executable downloads do not (http-exe-download: 0).

**Evasions.** An HTA served as text/html or application/octet-stream and compressed (gzip) or chunked so that the tag is not in clear text, delivery inside an archive, HTTPS, and mshta invoked with a remote URL whose response is gzip-encoded are missed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — drive-by compromise; https://attack.mitre.org/techniques/T1218/005/ — Mshta executes HTA files
- Detection: https://learn.microsoft.com/en-us/previous-versions/ms536496(v=vs.85) — Introduction to HTML Applications: the hta:application tag and the Content-Type: application/hta header servers must return

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise; T1218.005 https://attack.mitre.org/techniques/T1218/005/ — System Binary Proxy Execution: Mshta
- CVE: none found — searched: the ATT&CK technique pages fetched in this run (no CVE named; the behaviour exploits no vulnerability)

### Rules 621 and 622 — T1189 drive-by executable download (HTML Exploit II), 622 also the T1566.002 payload fetch

**Attack.** The drive-by landing page sends the browser straight to an executable payload, here with a meta refresh to /payload.exe, and the server returns a Windows PE file. The same final step ends a phishing-link chain (T1566.002), where the victim's browser fetches the linked executable.

**Signal.** 621 (heuristic): HTTP, server to client, HTML with <meta http-equiv="refresh"> whose url= target ends in an executable or script extension, i.e. a download started without a click. 622 (policy): HTTP, server to client, a response whose body starts with the DOS/PE magic MZ, i.e. a Windows executable delivered over clear-text HTTP.

**Rule logic.** Both delay-0 two-event rules on http.p_data bounded by http.p_data_len. 621: em_621_refresh_exe finds each http-equiv attribute, checks refresh and url= inside the same tag and compares the target suffix with the executable list. 622: em_622_pe requires a payload starting HTTP/ and the two bytes after the first blank line to be MZ. Lab: 621 1 alert on driveby-exe-download; 622 1 on driveby-exe-download and 1 on phish-link-download; both 0 on benign-browse.

**Look-alikes.** 622 fires on every clear-text executable download, including the http-exe-download look-alike (2 alerts: installer and update), by design; 621 tells that look-alike apart (0 alerts) because the vendor page links to the installer with a click target, not a refresh. A vendor page that auto-starts its installer download with a meta refresh would match 621.

**Evasions.** JavaScript redirects (location.href, a hidden iframe or a download attribute) instead of meta refresh (621); executables inside archives, ISO/MSI without the MZ start, chunked or compressed bodies, headers and body in separate segments (622); HTTPS for both.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — drive-by compromise; https://attack.mitre.org/techniques/T1566/002/ — spearphishing link leading to a payload download
- Detection: https://html.spec.whatwg.org/multipage/semantics.html#attr-meta-http-equiv-refresh — the Refresh state navigates to the url= target; https://en.wikipedia.org/wiki/DOS_MZ_executable — executables start with the magic MZ (4D 5A)

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise; T1566.002 https://attack.mitre.org/techniques/T1566/002/ — Phishing: Spearphishing Link
- CVE: none found — searched: the ATT&CK technique pages fetched in this run (no CVE named; the behaviour exploits no vulnerability)

### Rule 623 — T1566.002 phishing-link payload with a double extension

**Attack.** The phishing email (or a cloned portal) links to a payload named like a document, invoice.pdf.exe; Windows may hide the final extension, so the user believes the downloaded file is a PDF. Following the link fetches the executable.

**Signal.** HTTP, client to server: a request URI whose last path segment ends in a decoy document or image extension followed by an executable or script extension (.pdf.exe, .doc.scr, .jpg.js ...). Distinctive because real software is not named with a document extension in front of the executable one.

**Rule logic.** Two events, delay 0: event 1 em_623_double_ext(http.uri) strips query and fragment, takes the last segment and checks the two suffixes; event 2 prints the addresses. Lab: 1 alert on phish-link-download; 0 on benign-browse and on http-exe-download (AppSetup-2.4.1.exe has no decoy extension).

**Look-alikes.** Files carelessly named with two extensions by legitimate packagers would match; ordinary installers and documents do not.

**Evasions.** A payload name without a decoy extension, Unicode right-to-left override names, URL-encoded dots (%2e), a name given only in Content-Disposition, archives and HTTPS are missed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/002/ — spearphishing link to a malicious download
- Detection: https://attack.mitre.org/techniques/T1036/007/ — double file extension masquerading (File.txt.exe shown as File.txt) and its detection on file names

**References.**
- ATT&CK: T1566.002 https://attack.mitre.org/techniques/T1566/002/ — Phishing: Spearphishing Link; T1036.007 https://attack.mitre.org/techniques/T1036/007/ — Masquerading: Double File Extension
- CVE: none found — searched: the ATT&CK technique pages fetched in this run (no CVE named; the behaviour exploits no vulnerability)

### Rules 624 and 625 — T1505.003 web shell

**Attack.** After planting a command web shell (a PHP or CGI script that passes a request parameter to system()) on a web server, the adversary sends OS commands over HTTP (id, whoami, cat /etc/passwd) and reads their output in the response, keeping persistent access through the web server.

**Signal.** 624 (heuristic): HTTP, client to server, a parameter named cmd in the query string (?cmd= or &cmd=) or in a form body (body starts with cmd= or contains &cmd=). 625 (signature): HTTP, server to client, content holding the id(1) output shape uid=N(name) ... gid=N(name). Web pages do not return a process identity line; it appears only when a command ran on the server.

**Rule logic.** Both delay-0 two-event rules on http.p_data bounded by http.p_data_len. 624: em_624_cmd accepts only requests, searches the request line, then the body after the blank line. 625: em_625_id_output skips requests, finds uid= followed by digits and (, then gid= followed by digits and ( within 80 bytes. Lab: 624 3 alerts (GET cmd=id, GET cmd=whoami, POST cmd=...), 625 2 alerts (the two id-style responses); 0 on benign-browse.

**Look-alikes.** 624: applications with a legitimate cmd parameter (router and appliance UIs, some admin consoles) match and are not told apart. 625: a documentation page that quotes id output would match; ordinary pages do not.

**Evasions.** Shells using other parameter names, headers, cookies or encrypted/encoded command channels (China Chopper, base64 bodies), HTTPS, and discovery commands other than id (625) are missed; a response split so that uid= and gid= fall in different segments can be missed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1505/003/ — web shells placed on web servers for persistent access and command execution
- Detection: https://github.com/nsacyber/Mitigating-Web-Shells — NSA/ASD web-shell detection guidance (anomalous requests to rarely used URIs); public shell source https://gitlab.com/kalilinux/packages/webshells/-/raw/d7834ab03f27d58693a6e8d423430c4038cb2caa/php/simple-backdoor.php reads the cmd parameter; coreutils id.c https://raw.githubusercontent.com/coreutils/coreutils/bf69b398be709ff2a419e20bd5f64abb7469f089/src/id.c prints uid= gid= groups=

**References.**
- ATT&CK: T1505.003 https://attack.mitre.org/techniques/T1505/003/ — Server Software Component: Web Shell; T1033 https://attack.mitre.org/techniques/T1033/ — System Owner/User Discovery
- CVE: none found — searched: the ATT&CK technique pages fetched in this run (no CVE named; the behaviour exploits no vulnerability)

### Rule 626 — T1189 Shadyantra exploit-kit landing (HTML Exploit I and II tool)

**Attack.** The dataset names Shadyantra as the drive-by tool. It is a Phoenix-style exploit kit installed under /shadyantra/ on the attacker's web server; the victim's browser is brought to its landing script exploitselector.php, which reads the User-Agent, looks up a matching exploit page in its database and serves it (readfile of a page from its exploits folder).

**Signal.** HTTP, client to server: a request URI whose path contains exploitselector.php. Distinctive because it is the kit's own landing-script name, documented in its README as the URL clients must open, and not a common web file name.

**Rule logic.** Two events, delay 0: event 1 em_626_double_ext(http.uri) (helper name reused from the URI template) searches the path, before ? or #, for exploitselector.php case-insensitively; event 2 prints the addresses. Crafted trace: 1 alert; batch-3 lab traces: 0, since the lab reimplements only the payload markers, not the kit.

**Look-alikes.** None known: no benign product ships a script named exploitselector.php. All 12 default scenarios and 89 extra traces: 0 alerts.

**Evasions.** A renamed landing script or a redirect through another URL, HTTPS, and a kit hosted under a rewritten path that hides the file name are missed; the exploit pages the kit serves are operator-supplied and not covered by this rule.

**Sources.**
- Attack: https://raw.githubusercontent.com/beetlestance/Exploit-Kit%2D%2D%2DShadyantra/c1f083880a4e610182420a2a395398e30ff1204a/README.md — the kit README: clients open server/shadyantra/exploitselector.php, which chooses and deploys the exploit (line 21); https://attack.mitre.org/techniques/T1189/ — drive-by compromise
- Detection: none found — searched: GitHub search for Shadyantra, the kit repository (README, exploitselector.php), attack.mitre.org T1189

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise
- CVE: none found — searched: the ATT&CK technique pages fetched in this run (no CVE named; the behaviour exploits no vulnerability)

## Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Attack-signal explanation | `check_attack_signal.py --report rulegen/mmt-G2.md --rule <each of 615–626> --require-strength` (on the Mac, worktree `.venv`, `python -I`) | every rule and subsection PASS, 0 WARN | RESULT PASS |
| Compile (-Werror) + lint, runtime, attack, benign | `mmt-test-rule` gate per rule, final rule files (`logs/gate-6NN.log`) | 12/12 RESULT PASS (626 on the crafted trace) | PASS |
| Profiles | `mmt-test-rule --profiles rule-test` on the lab `out/` traces (`logs/prof-6NN.log`, 615–625) | checksum-bad and pcapng verdicts equal the originals for every attack and benign trace | PASS (NOTE: no checksum switch); 626 — (crafted trace, no profile) |
| Extra negatives | 89 traces (`logs/xneg-6NN.log`, list in `logs/xtrace-list.txt`) | alerts only on each rule's own attack traces; 622 also on http-exe-download (policy base rate) | NOTE |
| Existing-rule search | none run: benchmark mode, the shared rule folders of other writers and earlier batch-3 rules are off-limits | — | — |


## Uncertainty

- **Tool fidelity.** The HTTP attack traces are reimplementations: the lab README calls its markers representative, not tool-exact. Sources of the named tools were searched: Shadyantra (repo beetlestance/Exploit-Kit---Shadyantra @ c1f0838, README, exploitselector.php, exploitdb.php, otherfunctions.php; MrSqar-Ye/Shadyantra cited by the lab README returns 404) gave one stable constant, used in 626; its exploit pages are operator-supplied, so 620/621/622 rest on file-format constants (HTA media type, meta refresh, MZ), not on kit output. SEToolkit and Metasploit sources were not fetched (time budget): 623, 624 and 625 rest on generic double-extension, cmd-parameter and id-output constants; Metasploit's own web-shell payloads (meterpreter over HTTP, encoded bodies) would not match 624/625. MailEnabler/Thunderbird (T1534) are GUI tools; swaks produces the equivalent SMTP.
- **615 same-domain and IP-URL conditions.** Untested on a negative: no trace has a cross-domain message with an IP URL or an internal message with a host-name URL. The raw-IP link in the lab may be an artefact of a lab without DNS; a real internal phish with a host-name link is missed. Detection recall for T1534 is the weakest of the group.
- **Thresholds** 617 (4 / 60 s), 618 (50 / 10 s), 619 (20 / 60 s) are assumptions; the lab traces exceed them by a wide margin (5 rejections, 100 messages in 4.5 s), so slower or distributed variants are untested. Alert positions were checked: 618 fires on frame 1030 (the 50th SYN, 2.2 s in), 619 on frame 410 (the 20th RCPT), 617 on frames 41 and 50 (4th and 5th rejections).
- **Segmentation.** 620, 621, 622, 624 and 625 scan one HTTP segment (http.p_data); 622 needs the response headers and the first body bytes in one segment, 625 needs uid= and gid= in one segment. Lab responses fit in one segment; large real responses can split.
- **Encrypted transport.** STARTTLS or HTTPS hides every content signal; only 618 (TCP connection rate) still works.
- **626** is proven only on a crafted pcap (field-level rule, crafted acceptable per the skill; timing not relevant).

## Design choices taken unattended (would have been questions)

- Rule intent: ATTACK for all 12. PR: no. Issue: no.
- T1667 capture protocol column says TCP: 618 targets TCP connection rate to mail ports (primary), 619 adds the SMTP-content view. Assumption: the dataset's bombing traffic is SMTP over TCP from one host (swaks).
- T1566.002 capture protocol column is "-": targeted the HTTP fetch of the linked payload (the lab models it so); the email that carries the link is covered by 615/616 only when it matches their signals.
- Thresholds 617 (4/60 s), 618 (50/10 s), 619 (20/60 s): writer's assumptions, not tuned on any evaluation capture; alternatives listed above.
- Policy rules 616, 620, 622 run http-exe-download as an informational run (MMT `test_rule.sh` has no `--extra`); 618 runs browser-cdn-burst as informational (connection-rate class).
- CAPEC not looked up for these techniques (part left out of the References lines).

## No-rule captures

None: every G2 capture has at least one rule.

## Deviations

- Repo sync (Step 0), regression baseline, `check/` registration and regression (Step 7), archive (Step 8 bundle) and PR (Step 9) skipped: benchmark mode, no git allowed for writers, rules live in the shared `mmt-rules/` folder; the orchestrator commits.
- No `--valgrind`: not available through the MMT shim (test_rule.sh help).
- Container label set as `SRG_DOCKER_LABEL=attack-us26-b3r-mmt-g2=1`: the wrappers require key=value, the task gave the bare key.
- No `$WORK/brief.md`, `research.md` or `questions.md`: the brief, research (fetched sources, cited per rule), benign-scenario decisions and unattended answers are in this report. `fetch_intel.py` was not used: ATT&CK pages were fetched with curl (T1534, T1566.001, T1566.002, T1589.002, T1667, T1189, T1218.005, T1505.003, T1036.007, T1033).
- The `xneg`, `prof` and `cand` logs were produced before the last header-comment edits (References line encoding, pinned source URLs, 618 Constants); the edits touch comments only, and the final files were re-gated (`logs/gate-6NN.log`).
- Python on the Mac (the checker, the crafted-pcap generator, one JSON parse) first ran with `python3 -I` without activating the worktree `.venv`; the checker and generator were re-run inside `.venv` (stdlib only, same outputs).
- Seven-part explanations were written in this report directly rather than in a separate `$WORK/attack-signal.md`; `check_attack_signal.py` is run on the report and every rule.
- Fairness incidents: see the fairness statement (recursive grep filtered; one xmllint glob over other writers' files, names only).
- Source citations of fetched HTML pages give the line number in the fetched copy (`line N of the fetched page`); Microsoft's Office file-format reference page returned no extension table to curl, so macro-enabled types are cited from the IANA registry instead.
