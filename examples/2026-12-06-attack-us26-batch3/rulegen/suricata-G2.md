# suricata-G2 - issue #91 batch 3 (ATT&CK US26) rule-generation bundle

- **Engine:** Suricata 7.0.17 (`INFO image jasonish/suricata:7.0.17@sha256:6f915ca6… 0b51818c4e0a 7.0.17`), run only through skills/suricata-rule-generator/scripts (pinned, Docker-only).
- **Skill:** suricata-rule-generator v1.9.0, run **unattended**. Every confirm or approve gate took the recommended answer, and the design choices are recorded under *Deviations*. No PR, no commit, no push, no git state change. The only git commands were two read-only `git log -1` calls on the DGX clones (SRG and cyberlab) to record their commits.
- **Where:** every engine run, cyberlab lab and test ran on the DGX (dgx-spark-remote, Ubuntu arm64) under `~/experiments/attack-us26-b3/rulegen/suricata-G2/`, with the SRG clone at d6b1d86 and cyberlab 1.8.0 @123cef8. Nothing ran on the Mac except fetching sources and running `check_attack_signal.py`.
- **Date:** 2026-12-06.
- **Result: COMPLETE for all 11 rules on lab captures (real tools or reimplementations, none crafted).** Steps 7 and 9 (tests/ registration, PR) were skipped by the brief, so this is COMPLETE in the batch sense, not a registered skill run. 8 captures, 8 rule files, 11 rules (sids 1092450–1092487, rev:1).
  - Every rule passed `test_rule.sh` (`RESULT PASS`): it fires on its G2 lab attack trace and has 0 alerts on the same-protocol lab traces, my extra look-alike benign trace, and all 8 benign-noise scenarios.
  - Capture profiles (checksum-bad, pcapng) gave the same verdicts with `-k none`.
  - The evidence is lab traffic only (real tools or reimplementations), never dataset traffic. Detection on the dataset is therefore unmeasured here.

## Fairness statement
- **Given:** only the 8 G2 capture metadata lines (group, capture, tactic, technique, sub, origin, attack, protocol, tool) and the batch-3 lab-builder traces and docs (`lab/shared/G2/README.md`, `~/experiments/attack-us26-b3/traces/G2-MANIFEST.tsv`).
- **Looked at, all fetched in this run:**
  - ATT&CK pages via fetch_intel.py: T1534, T1566.001, T1566.002, T1589.002, T1667, T1189, T1505.003, T1036.007 and T1218.005.
  - CAPEC: the STIX mapping for those techniques, plus the pages for CAPEC-98, CAPEC-163 and CAPEC-650.
  - RFC 3463 and RFC 5321.
  - The Suricata 7.0 file-keywords and thresholding docs.
  - Tool pages and source: swaks, theHarvester, SEToolkit, Metasploit web_delivery.rb, and the Shadyantra exploit kit (raw README, exploitselector.php and the exploits/ tree of beetlestance/Exploit-Kit---Shadyantra, the repository found under that name).
  - The ET Open suricata-7.0.3 ruleset, downloaded fresh into my work dir.
- **Traffic used:**
  - The G2 lab traces.
  - Two extra benign look-alike traces that I generated (below).
  - The batch-2 refresh traces: the 8 benign-noise scenarios, plus samba-ad, forced-auth and loic as non-gating `--extra` negatives.
- **Not touched:**
  - Nothing under ~/datasets/, no US26 or CSE-CIC-IDS2018 pcap or CSV, no labels, and no per-technique results or tables from the paper.
  - No other writer's work dir or rule files.
  - Not the batch-2 `repro/` dir: the ET tarball was downloaded anew instead.
- **Ids:** every ATT&CK, CAPEC and CVE id on a References line was confirmed by a page fetched in this run.

## Lab method and provenance
- **Lab-builder traces (G2, `~/experiments/attack-us26-b3/traces/`, sha256 in G2-MANIFEST.tsv):**
  - **real** (swaks against a real Postfix 3.7.11): internal-phish, phish-attachment, email-bomb and benign-mail.
  - **real** (curl against Apache 2.4.71): benign-browse.
  - **reimplementation:** email-enum (RCPT TO probing; the real Postfix gives the 250/550 replies), driveby-html-compiler, driveby-exe-download, webshell (an inert CGI) and phish-link-download.
  - All payloads are inert stand-ins.
- **Extra traces I generated** (`lab/suricata/G2/labs/`, cyberlab run + verify RESULT PASS, < 1 MB, `lab/suricata/G2/SHA256SUMS`). Both are **real** tools against real servers. Both reuse the lab builder's images read-only with my own compose project (`cyberlab-attack-us26-b3-suricata-g2-*`, label `attack-us26-b3-suricata-g2`, at most 3 containers) and their own subnets (198.51.100.224/28 and 198.51.100.240/28):
  - `smtp-benign2/out/benign-lookalike.pcap` (172 frames, sha256 a2bf507e7c8e4572…; swaks + Postfix) has 8 ordinary messages:
    - links to named hosts, one of them a login URL (`https://portal.lab.test/login?next=…`);
    - .pdf, .docx and .xlsx attachments;
    - one mistyped recipient (one `550 5.1.1`);
    - a 5-message burst.
  - `http-benign2/out/benign-lookalike.pcap` (70 frames, sha256 4ddb90b8bc2a3f3d…; curl + Apache) has:
    - .pdf and .zip downloads;
    - a page that mentions HTA in prose;
    - `?q=whoami+command+meaning` and `?cmd=status`;
    - a login POST;
    - `report.pdf.html`.
- **Crafted:** none.
- **Checksum mode:** `-k none` (the test_rule.sh default) everywhere. In Suricata's default `checksum-checks: auto` most lab traces give 0 alerts, because their checksums are offloaded (profile NOTE). The evaluation must use `-k none`.
- **Variables:** every rule uses `any any`, so `HOME_NET=any EXTERNAL_NET=any` was used throughout. No rule depends on HOME_NET, so the batch-2 `HOME_NET 198.51.100.160/28` benign-noise variant is not needed.

## Per-technique result

| Capture | Rules | Provenance (attack trace) | Attack alerts | Benign alerts (lab benign + look-alike + 8 benign-noise) | Gate |
|---|---|---|---|---|---|
| T1534-Internal_Spear-phishing-SMTP | 1092450 | smtp-delivery/internal-phish.pcap (real swaks; 7d0f4349…) | 1 | 0 (benign-mail, email-bomb, email-enum, phish-attachment, smtp benign-lookalike, 8 benign-noise) | PASS (heuristic) |
| T1566.001-Phishing-SMTP | 1092455 | smtp-delivery/phish-attachment.pcap (real swaks; b710e72a…) | 1 | 0 (same set) | PASS |
| T1566.002-Phishing | 1092460 | http-delivery/phish-link-download.pcap (reimpl.; 3fc39a34…) | 1 | 0 (benign-browse, the 3 other HTTP attack traces, http benign-lookalike, 8 benign-noise) | PASS |
| T1589.002-Gather_Victim_Identity_Information-SMTP | 1092465 | smtp-delivery/email-enum.pcap (reimpl., real Postfix replies; 3f208646…) | 2 (5 rejects, alerts from the 4th) | 0 (incl. look-alike with 1 bounce) | PASS |
| T1667-Email_Bombing-TCP | 1092470 | smtp-delivery/email-bomb.pcap (real swaks; 10a3b44d…) | 70 (100 messages; 22 in default checksum mode) | 0 (incl. email-enum and the 5-message burst) | PASS |
| T1189-Drive-by_Compromise-HTTP1 | 1092475, 1092476 | http-delivery/driveby-html-compiler.pcap (reimpl.; ec8dab1e…) | 1, 1 | 0, 0 | PASS |
| T1189-Drive-by_Compromise-HTTP2 | 1092480 | http-delivery/driveby-exe-download.pcap (reimpl.; 72ef31fb…) | 1 | 0 (phish-link-download passed as --extra: 1, same delivery step) | PASS (policy-style) |
| T1505.003-Server_Software_Component-HTTP | 1092485, 1092486, 1092487 | http-delivery/webshell.pcap (reimpl.; e4b36252…) | 2, 1, 2 | 0, 0, 0 | PASS |

**False-positive rate per engine (Suricata):** 0 alerts across all 11 rules on every gating benign trace:
- 8 benign-noise scenarios;
- benign-mail and benign-browse;
- the two look-alike traces;
- the other-technique G2 traces.

On the non-gating batch-2 extras (samba-ad ×7, forced-auth ×9, loic ×4) every rule gave 0.

**Cross-firing matrix** (all 11 rules co-loaded, `matrix-final.txt`):

| Trace | Alerts |
|---|---|
| smtp benign-mail | - |
| smtp email-bomb | 1092470:70 |
| smtp email-enum | 1092465:2 |
| smtp internal-phish | 1092450:1 |
| smtp phish-attachment | 1092455:1 |
| http benign-browse | - |
| http driveby-exe-download | 1092480:1 |
| http driveby-html-compiler | 1092475:1 1092476:1 |
| http phish-link-download | 1092460:1 **1092480:1** |
| http webshell | 1092485:2 1092486:1 1092487:2 |
| 8 benign-noise, smtp-benign2, http-benign2 | - |

The only cross-fire is 1092480 (the T1189 executable-download rule) on the T1566.002 payload download, which is the same delivery step.

**Closest existing rules** (ET Open suricata-7.0.3, same traces):
- 2013476 "ET HUNTING SUSPICIOUS *.pdf.exe in HTTP URL" fires 1 on phish-link-download. My 1092460 generalises it to any document.ext.executable pair.
- 2100498 "GPL ATTACK_RESPONSE id check returned root" fires 2 on webshell. My 1092487 generalises it to any uid.
- 2013478 and 2001683 fire nowhere: no Content-Disposition, and the inert stub has no PE header.
- No ET rule covers HTA responses, macro-enabled SMTP attachments, SMTP recipient enumeration, SMTP message rate or bare-IP links in mail.

## How tested (exact commands, DGX)
```bash
. ~/experiments/attack-us26-b3/bin/env.sh; S=$SRG/skills/suricata-rule-generator/scripts
cd ~/experiments/attack-us26-b3/rulegen/suricata-G2
$S/suricata.sh lint --rules rules-tested                 # PASS lint 11 rule(s) loaded, 0 failed
bash gates.sh | tee gates.txt                            # one test_rule.sh per rule (per-rule/ files), e.g.:
$S/test_rule.sh --rule per-rule/1092465.T1589.002-Gather_Victim_Identity_Information-SMTP.rules --sid 1092465 \
  --attack $B3/traces/smtp-delivery/email-enum.pcap \
  --benign $B3/traces/smtp-delivery/{benign-mail,email-bomb,internal-phish,phish-attachment}.pcap \
  --benign labs/smtp-benign2/out/benign-lookalike.pcap \
  --benign ~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/{browser-cdn-burst,dns,internet-scan,rdp,smb,tls-retry-reset,tls-retry-reset-nat,win-keepalive}.pcap \
  --extra ~/experiments/attack-us26-b2/refresh/labs/{samba-ad,forced-auth,loic}/out/*.pcap \
  --min-alerts 1 --evidence evidence/test-1092465
# capture profiles, from the lab builder's out/ dir (traces + out/profiles):
$S/test_rule.sh --rule per-rule/<sid>.*.rules --sid <sid> --attack $B3/labs/G2/<lab>/out/<attack>.pcap \
  --benign $B3/labs/G2/<lab>/out/<benign>.pcap --profiles rule-test --evidence evidence/prof-<sid>   # prof.txt
bash tmp/matrix.sh rules-tested tmp/out-final > matrix-final.txt
```
Benign-noise traces were read from `~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/`, the cyberlab out dir with verify.json. They are the same files as `refresh/traces/benign-noise/`. All 8 were attached as `--benign`; none was excluded.

Copies are in `lab/suricata/G2/`:
- `rules-tested/`: the per-rule files that were tested;
- `gates.txt`, `prof.txt`, `matrix-final.txt`, `gates.sh` and `matrix.sh`;
- the two extra labs.

The delivered files in `rules-suricata/` are byte-identical to the DGX `rules-tested/` copies (sha256 compared).

## How the attack works and how the rule detects it

### Rule 1092450 — T1534 Internal spearphishing (SMTP)

**Attack.** The adversary already controls an internal account or host. From that account it mails a colleague a lure through the organisation's own mail server: the dataset uses MailEnable as the server and Thunderbird as the client. The mail urges the user to click a link to an adversary-controlled page that harvests credentials or delivers a payload. Because the sender is a trusted colleague, the user is more likely to act.

**Signal.** In SMTP, client to server, a message line carries an http or https URL whose host is a bare IPv4 address (`http://a.b.c.d/…`). This is distinctive because ordinary internal mail links named hosts such as the intranet, a wiki or SaaS sites. A lure that points at a raw IP is a long-standing phishing marker: the attacker's ad-hoc server has no DNS name. This is a **heuristic**: it flags the link style, not the intent.

**Rule logic.** `alert smtp any any -> any any` with `flow:established,to_server`, a raw stream `content:"http"` (nocase), then the pcre `https?://(?:\d{1,3}\.){3}\d{1,3}(?:[:/?#\s]|$)`. There is no threshold: one alert per message chunk.
- Tests showed that `file.data` does not see a plain (non-MIME) SMTP body in Suricata 7.0.17, so the raw reassembled stream is used.
- The rule fired 1 on internal-phish.

**Look-alikes.** Legitimate mail that links an IP address: device admin pages, monitoring alerts, internal tools without DNS. The rule fires on these, which is why it is labelled a heuristic. Links to named hosts, including login URLs (`https://portal.lab.test/login…`, in the look-alike trace), do not fire.

**Evasions.** These are all missed:
- a link to a registered domain or a URL shortener;
- HTML-only bodies encoded in base64 or quoted-printable;
- STARTTLS or SMTPS between client and server;
- mail submitted over MAPI or Exchange RPC instead of SMTP;
- links inside attachments.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1534/ — internal spearphishing from compromised accounts against colleagues.
- Attack: https://attack.mitre.org/techniques/T1566/002/ — link-based phishing lures that send users to adversary-controlled pages.
- Detection: none found — searched: ET Open suricata-7.0.3 ruleset (no internal-phishing or bare-IP-link SMTP rule), ATT&CK T1534 detection notes.

**References.**
- ATT&CK: T1534 https://attack.mitre.org/techniques/T1534/ — Internal Spearphishing
- CAPEC: CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: ATT&CK T1534 page, cve.org (technique abuse, not a vulnerability)

### Rule 1092455 — T1566.001 Spearphishing attachment (SMTP)

**Attack.** An external sender mails the victim a malicious document, typically a macro-enabled Office file, posing as an invoice or another business document. When the user opens it and enables macros, the embedded VBA runs and installs or downloads malware. This is the dataset's CIC2018-origin "send emails containing malicious documents".

**Signal.** In SMTP, client to server, a MIME attachment's file name ends in a macro-enabled Office extension: .docm, .dotm, .xlsm, .xltm, .xlam, .pptm, .potm, .ppsm or .sldm. Suricata's SMTP MIME decoder tracks the attachment as a file and exposes `file.name`. This is distinctive because ordinary business mail carries .docx, .xlsx and .pdf. The "m" extensions exist only to carry VBA macros.

**Rule logic.** `alert smtp any any -> any any` with `flow:established,to_server`, `file.name; content:"m"; endswith` as a cheap prefilter, and the pcre `\.(?:doc|dot|xls|xlt|xla|ppt|pot|pps|sld)m$` (case-insensitive). There is no threshold. It fired 1 on phish-attachment (invoice-884213.docm).

**Look-alikes.** Legitimate macro workbooks mailed between finance or engineering staff fire, and the rule cannot tell them apart. Plain .docx, .xlsx and .pdf attachments (look-alike trace) do not fire.

**Evasions.** These are all missed:
- legacy .doc or .xls files with macros;
- documents inside .zip, .iso or .img archives;
- a renamed extension (.doc that is really .docm);
- RTF or OLE exploits that need no macros;
- links to the document instead of an attachment;
- STARTTLS.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/001/ — spearphishing emails with malicious attachments such as Office documents.
- Detection: none found — searched: ET Open suricata-7.0.3 ruleset (no generic macro-enabled attachment rule). The rule relies on Suricata file tracking (file.name) for SMTP MIME attachments, which the engine tests confirmed.

**References.**
- ATT&CK: T1566.001 https://attack.mitre.org/techniques/T1566/001/ — Phishing: Spearphishing Attachment
- CAPEC: CAPEC-98 https://capec.mitre.org/data/definitions/98.html — Phishing; CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: ATT&CK T1566.001 page, cve.org (delivery technique; the document exploits no specific CVE in this capture)

### Rule 1092460 — T1566.002 Spearphishing link (HTTP payload fetch)

**Attack.** The phishing mail links to an adversary site: here a SEToolkit site clone, a cloned login portal. The user clicks it and downloads a payload disguised as a document, such as `invoice.pdf.exe` built with Metasploit. Running it opens a session back to the attacker. The capture's protocol column is "-", so this rule targets the network-visible step: the HTTP fetch of the disguised payload.

**Signal.** In an HTTP request, client to server, the URI path ends in a document or media extension followed by an executable or script extension (.pdf.exe, .doc.scr, .jpg.js, and so on). This is distinctive because legitimate sites do not publish executables named as documents. The double extension only fools users whose system hides the last extension (ATT&CK T1036.007).

**Rule logic.** `alert http any any -> any any` with `flow:established,to_server`, `http.uri; content:"."`, then the pcre `\.(?:pdf|docx?|xlsx?|pptx?|rtf|txt|csv|jpe?g|png|gif|zip|rar|mp3|mp4)\.(?:exe|scr|pif|com|bat|cmd|js|jse|vbs|vbe|wsf|hta|lnk|msi|jar|ps1)(?:$|[?#])` (case-insensitive). It fired 1 on phish-link-download.

**Look-alikes.** Names such as `report.pdf.html` (look-alike trace) or a `.tar.gz` do not fire, because the second extension is not executable. Rare legitimate files such as `setup.zip.exe` self-extractors fire.

**Evasions.** These are all missed:
- a payload without a double extension, or with a Unicode right-to-left override;
- archives;
- HTTPS;
- a file name given only in the Content-Disposition header;
- the session that follows.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/002/ — spearphishing links that lead users to download malicious content.
- Attack: https://attack.mitre.org/techniques/T1036/007/ — double file extensions used to disguise executables.
- Attack: https://github.com/trustedsec/social-engineer-toolkit — SEToolkit, the dataset's site-clone and phishing tool.
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz — ET Open sid 2013476 "ET HUNTING SUSPICIOUS *.pdf.exe in HTTP URL" (fires 1 on the same trace).

**References.**
- ATT&CK: T1566.002 https://attack.mitre.org/techniques/T1566/002/ — Phishing: Spearphishing Link; T1036.007 https://attack.mitre.org/techniques/T1036/007/ — Masquerading: Double File Extension
- CAPEC: CAPEC-98 https://capec.mitre.org/data/definitions/98.html — Phishing; CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: ATT&CK T1566.002 page, cve.org

### Rule 1092465 — T1589.002 Email address gathering (SMTP recipient validation)

**Attack.** The adversary builds a list of candidate addresses, for example with theHarvester. A verifier (bulk-email-verifier) then connects to the target's mail server and, for each candidate, sends MAIL FROM and RCPT TO followed by RSET, never DATA. A 250 reply confirms that the mailbox exists. A 550 "5.1.1 user unknown" reply rules it out. The validated list feeds later phishing.

**Signal.** In SMTP replies (server port 25, 587 or 2525), server to client, the rule looks for permanent failures carrying the enhanced status `5.1.1` (RFC 3463 X.1.1, bad destination mailbox address) or the text "user unknown", "unknown user", "no such user" or "mailbox unavailable". It alerts when there are at least 4 to the same client within 120 s. This is distinctive because a legitimate sender rarely addresses several non-existent mailboxes on one server in two minutes. An enumerator produces one reject per wrong guess.

**Rule logic.**
- `alert tcp-pkt any [25,587,2525] -> any any` with `flow:established,to_client` and `content:"5"; depth:1`. The source ports keep FTP or other 5xx replies out.
- The pcre is `^5\d\d[ -](?:5\.1\.1|[^\r\n]{0,200}(?:user unknown|unknown user|no such user|mailbox unavailable))` (multiline, case-insensitive).
- `detection_filter:track by_dst, count 3, seconds 120` alerts from the 4th reject.
- tcp-pkt (packet payload) was chosen after testing: raw-stream matching on the server side of the SMTP flow reported only 1 of the 5 rejects, and per-packet matching counts all 5.
- It fired 2 on email-enum (5 rejects).

**Look-alikes.** One or two bounces from typos fire nothing: the look-alike trace has one `550 5.1.1` and gives 0. A mailing-list server sending to a stale list can hit 4 or more unknown users in 2 minutes and would fire.

**Evasions.** These are all missed:
- slow probing (fewer than 4 rejects per 2 minutes per client);
- probing spread over many source IPs;
- catch-all domains that accept every RCPT;
- servers that defer the reject to after DATA, or give 252;
- VRFY or EXPN probing;
- STARTTLS;
- theHarvester's search-engine (OSINT) collection over HTTPS, which never touches the victim.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1589/002/ — adversaries gather and validate victim email addresses.
- Attack: https://github.com/laramies/theHarvester — the dataset's address-collection tool.
- Attack: https://www.rfc-editor.org/rfc/rfc5321.txt — RCPT/VRFY semantics and the address-harvesting security note (section 7.3).
- Detection: https://www.rfc-editor.org/rfc/rfc3463.txt — X.1.1 "Bad destination mailbox address", the reply code the rule counts. No public IDS rule found (searched ET Open suricata-7.0.3).

**References.**
- ATT&CK: T1589.002 https://attack.mitre.org/techniques/T1589/002/ — Gather Victim Identity Information: Email Addresses
- CAPEC: none found — searched: CAPEC STIX mapping for T1589.002 (only the Pretexting pattern via the parent T1589, which does not describe address validation)
- CVE: none found — searched: ATT&CK T1589.002 page, cve.org (protocol feature abuse)

### Rule 1092470 — T1667 Email bombing (SMTP over TCP)

**Attack.** The adversary floods one mailbox through the victim's mail server with a large volume of messages. The dataset uses swaks in a loop; the lab sent 100 messages in about 4.5 s. The flood buries legitimate mail and disrupts the user, and it often covers for other activity such as a help-desk pretext call. The capture's protocol column is "TCP"; on the wire this is SMTP over TCP port 25 (or 587).

**Signal.** In TCP payload, client to mail server, the rule counts the SMTP `DATA` command, which is sent once per message actually submitted. It alerts on more than 30 from one source in 60 s. This is distinctive because one client normally submits a handful of messages a minute, while a bomb submits dozens to hundreds. Counting DATA instead of MAIL FROM keeps it apart from recipient enumeration (email-enum sends 10 MAIL FROM and no DATA, and gives 0 alerts).

**Rule logic.**
- `alert tcp-pkt any any -> any [25,587,2525]` with `flow:established,to_server`.
- `content:"DATA|0d 0a|"` (nocase), then the pcre `(?:^|\n)DATA\r\n`.
- `detection_filter:track by_src, count 30, seconds 60`.
- It fired 70 on email-bomb with `-k none` (22 in default checksum mode). Treat counts as indicative: they vary with engine threading.

**Look-alikes.** A busy legitimate relay, a smarthost or a bulk-mail sender submitting more than 30 messages a minute from one IP fires; exclude known relays with a pass rule or a header address group. A 5-message burst of notifications (look-alike trace) does not fire.

**Evasions.** These are all missed:
- distributed bombing from many sources, including subscription bombing that triggers third-party newsletters;
- bombing slower than 30 messages a minute;
- BDAT/CHUNKING submission;
- SMTPS on 465 or STARTTLS;
- many recipients per message.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1667/ — email bombing that floods targeted addresses with messages.
- Attack: https://jetmore.org/john/code/swaks/ — swaks, the dataset's SMTP transaction tool.
- Detection: none found — searched: ET Open suricata-7.0.3 ruleset (no SMTP message-rate rule), ATT&CK T1667 detection notes.

**References.**
- ATT&CK: T1667 https://attack.mitre.org/techniques/T1667/ — Email Bombing
- CAPEC: none found — searched: CAPEC STIX mapping (no pattern maps to T1667)
- CVE: none found — searched: ATT&CK T1667 page, cve.org (volume abuse, no vulnerability)

### Rules 1092475 and 1092476 — T1189 Drive-by compromise, HTML Exploit I (HTA)

**Attack.** The user visits a compromised or adversary site; the dataset uses Apache with Shadyantra. The candidate Shadyantra kit (identified by name only) serves the exploit chosen for the visitor's browser from `exploitselector.php`. For "HTML Exploit I - HTML Compiler" the page delivers an HTML Application (HTA). Windows runs it with mshta.exe outside the browser sandbox, so its VBScript or JScript, for example a `WScript.Shell` object, runs with the user's rights. Assumption: "HTML Compiler" is modelled as an HTA delivered over HTTP.

**Signal.** In an HTTP response, server to client, the body contains the `<hta:application` element (1092475), or the response carries `Content-Type: application/hta` (1092476). This is distinctive because ordinary web pages never declare themselves an HTA. The element and the MIME type exist only to make mshta run the page as a local program.

**Rule logic.**
- 1092475: `alert http any any -> any any` with `flow:established,to_client` and `file.data; content:"<hta:application"; nocase; fast_pattern`.
- 1092476: the same header and flow, with `http.content_type; content:"application/hta"; nocase; startswith`.
- There is no threshold. Each fired 1 on driveby-html-compiler.

**Look-alikes.** Pages that mention HTA in prose (look-alike trace hta-faq.html) do not fire. Legitimate HTA downloads, which are rare (old enterprise admin tools), fire.

**Evasions.** These are all missed:
- HTTPS;
- an HTA inside a .zip, an .iso or a .lnk;
- a script-built HTA written to disk by JavaScript;
- compressed bodies beyond the decompression limits;
- HTML served as text/html without the element (both rules miss);
- exploit-kit landing pages that deliver other exploits, such as Shadyantra's browser-crash pages.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — drive-by compromise through visited websites.
- Attack: https://attack.mitre.org/techniques/T1218/005/ — mshta.exe runs .hta HTML Applications outside the browser's security context.
- Attack: https://raw.githubusercontent.com/beetlestance/Exploit-Kit---Shadyantra/master/README.md — README of the Shadyantra exploit kit (exploitselector.php serves per-browser exploits). Identified as the dataset's tool by name only (candidate identification).
- Detection: none found — searched: ET Open suricata-7.0.3 ruleset (no generic hta:application or application/hta response rule).

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise; T1218.005 https://attack.mitre.org/techniques/T1218/005/ — System Binary Proxy Execution: Mshta
- CAPEC: none found — searched: CAPEC STIX mapping (no pattern maps to T1189)
- CVE: none found — searched: ATT&CK T1189 page, cve.org (HTA delivery abuses a feature; no CVE for this capture)

### Rule 1092480 — T1189 Drive-by compromise, HTML Exploit II (executable download)

**Attack.** The drive-by page, here a "preparing your download" page with a meta refresh, makes the browser fetch a Windows executable from the adversary's Apache server. The user is lured to run it. This is the dataset's "HTML Exploit II - Executable Download" (Apache + Shadyantra).

**Signal.** In an HTTP response, server to client, the body starts with the DOS `MZ` header and the Content-Type names an executable or raw binary type: application/x-msdownload, x-msdos-program, x-dosexec, x-ms-dos-executable, x-executable, vnd.microsoft.portable-executable or octet-stream. This is distinctive because ordinary browsing returns HTML, images, scripts and documents, not Windows programs. This is a **policy-style** rule: legitimate software downloads over plain HTTP look the same.

**Rule logic.** `alert http any any -> any any` with `flow:established,to_client`, `file.data; content:"MZ"; startswith`, then `http.content_type` with the pcre `^application/(?:x-msdownload|…|octet-stream)`.
- Suricata 7 rejects rules that mix request and response buffers ("conflicting directions"), so the request URI is not used.
- The lab stub has no PE header, so the rule does not require `PE\0\0`. Real PE files always carry `MZ` at offset 0.
- It fired 1 on driveby-exe-download, and 1 on phish-link-download (same delivery step, reported as a cross-fire).

**Look-alikes.** Installers and updates downloaded over plain HTTP fire. .pdf and .zip downloads (look-alike trace) and ordinary pages do not.

**Evasions.** These are all missed:
- HTTPS;
- executables inside .zip or .iso archives, or served with an image or text Content-Type;
- script payloads (.js, .vbs, .hta);
- in-memory exploits that drop no file over HTTP.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — drive-by compromise, including delivery of malicious downloads to visitors.
- Attack: https://raw.githubusercontent.com/beetlestance/Exploit-Kit---Shadyantra/master/README.md — README of the Shadyantra exploit kit (candidate identification by name).
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz — ET Open PE-download rules key on `file.data; content:"MZ"; startswith` (for example sid 2001683). That rule does not fire here because the stub lacks a PE header.

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise
- CAPEC: none found — searched: CAPEC STIX mapping (no pattern maps to T1189)
- CVE: none found — searched: ATT&CK T1189 page, cve.org

### Rules 1092485, 1092486 and 1092487 — T1505.003 Web shell

**Attack.** The adversary plants a server-side script on a web server; the dataset uses Metasploit. It then drives the script over HTTP: each request carries an OS command in a parameter, the script runs it, and the response returns the output. First commands are usually host reconnaissance such as id, whoami, uname or cat /etc/passwd. This gives persistent remote command execution.

**Signal.**
- 1092485 and 1092486: in an HTTP request, client to server, a parameter named cmd, command, exec, execute, shell or run carries a host-recon command. The commands are id, whoami, uname, hostname, pwd, ifconfig/ipconfig, ls/dir, ps, netstat, systeminfo, net user, and cat /etc/passwd or shadow. 1092485 reads the URI; 1092486 reads the url-encoded POST body.
- 1092487: in an HTTP response, server to client, the body contains Unix `id` output, `uid=N(name) gid=N(`.
- This is distinctive because web applications do not take shell commands as parameter values, and web pages do not print id output.

**Rule logic.** All three are `alert http any any -> any any` with no threshold.
- 1092485: `flow:established,to_server`, `http.uri; content:"="`, then the pcre `[?&](?:cmd|command|exec|execute|shell|run)=(?:id|whoami|…|cat(?:%20|\+| )(?:%2f|/)etc(?:%2f|/)(?:passwd|shadow))(?:$|[&%+ ])`.
- 1092486: the same alternation on `http.request_body`, anchored at `(?:^|&)`.
- 1092487: `flow:established,to_client`, `http.response_body; content:"uid="`, then the pcre `uid=\d+\([^)\s]{1,32}\) gid=\d+\(`.
- Results on webshell: 2, 1 and 2 alerts.

**Look-alikes.** A search for the word whoami (`?q=whoami…`) and an API call `?cmd=status` (look-alike trace) do not fire. Admin consoles and web file managers or connector-style APIs that take a `cmd=` parameter with short values such as `ls`, `dir`, `ps` or `id` would fire (1092485/1092486), as would documentation pages that quote id output (1092487).

**Evasions.** These are all missed:
- other parameter names, or headers or cookies as the command channel;
- base64-, XOR- or AES-wrapped shells (China Chopper, Behinder, Godzilla) and Metasploit meterpreter stagers;
- commands outside the list;
- HTTPS;
- Windows command output (1092487 reads Unix id output only).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1505/003/ — web shells installed on servers for persistent command execution.
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/multi/script/web_delivery.rb — the Metasploit Framework (the dataset's tool) script web-delivery module.
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz — ET Open/GPL sid 2100498 "GPL ATTACK_RESPONSE id check returned root" (fires 2 on the same trace; 1092487 generalises it to any uid).

**References.**
- ATT&CK: T1505.003 https://attack.mitre.org/techniques/T1505/003/ — Server Software Component: Web Shell
- CAPEC: CAPEC-650 https://capec.mitre.org/data/definitions/650.html — Upload a Web Shell to a Web Server
- CVE: none found — searched: ATT&CK T1505.003 page, cve.org (the shell is post-exploitation; no CVE for this capture)

**Check:** `python3 skills/suricata-rule-generator/scripts/check_attack_signal.py --report examples/2026-12-06-attack-us26-batch3/rulegen/suricata-G2.md --rule examples/2026-12-06-attack-us26-batch3/rules-suricata/10924{50,55,60,65,70,75,80,85}.*.rules` printed **RESULT PASS** (152 checks; `lab/suricata/G2/check_attack_signal.txt`).

## No-rule captures
None. Every G2 capture got at least one rule. Two of them are named as weaker classes:
- 1092450 is a **heuristic**: a bare-IP link in mail.
- 1092480 is **policy-style**: any Windows executable over HTTP.

All rules are blind to an encrypted transport: SMTP with STARTTLS or SMTPS, and HTTPS. If the dataset's sessions are encrypted, these rules will not see them.

## Deviations (unattended choices and skill departures)
- **Design gates:** every design gate (Step 1 clarifications, Step 3 approval) took the recommended answer:
  - variables `any`;
  - thresholds as stated: enumeration 4 rejects in 120 s by client, bombing 31 DATA in 60 s by source;
  - `PR: no`.
- **Steps 7 and 9 skipped:** no `tests/` registration and no PR. The orchestrator owns integration and commits.
- **One alerting rule per test file:** `test_rule.sh` accepts only one alerting rule per file, but the delivery files for T1189-HTTP1 and T1505.003 hold 2 and 3 rules. Each rule was tested from a per-rule copy (`lab/suricata/G2/rules-tested/`), and the co-loaded matrix gives the same per-sid counts.
- **Protocol assumptions:**
  - T1667 "TCP" means SMTP on 25, 587 or 2525, read as TCP payload.
  - T1566.002 "-" means the HTTP payload fetch.
  - T1189-HTTP1 "HTML Compiler" is modelled as an HTA.
  - The Shadyantra repo is identified as the dataset tool by name only.
- **Keyword choices from engine tests:** `file.data` does not expose a non-MIME SMTP body in 7.0.17, so 1092450 uses the raw stream. Raw-stream matching on the SMTP server side counted 1 of 5 rejects, so 1092465 uses `tcp-pkt`.
- **Thresholds:** counts are not stable across runs or checksum modes (dgx-setup gotcha 8), so gates use `--min-alerts 1`.
- **Not written:** a Shadyantra-landing rule on `exploitselector.php`. It would be tool-exact but untestable on the lab traces, and the tool identification is uncertain.
