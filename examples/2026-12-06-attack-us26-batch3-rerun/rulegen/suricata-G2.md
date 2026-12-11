# Suricata G2 rule writer (US26 batch-3 re-run, issue #91): COMPLETE for 8 of 8 captures

Writer suricata-G2. 8 rule files, 12 alerting rules (sids 1094450 to 1094487) for the G2 email and web delivery captures. Every rule alerts on its lab attack trace and gives 0 alerts on the 2 G2 benign traces, on every gating scenario of the default benign set (8 benign-noise + 4 look-alikes) and on 6 batch-2 real traces. `check_attack_signal.py --require-strength` printed RESULT PASS. The rules are left uncommitted in the worktree; the orchestrator commits them.

Dataset labelling: not a labelled dataset — the writer was blind to US26 labels and captures; the rules were designed and tested only on lab traffic.

## Engine and status
- Engine: Suricata 7.0.17, image `jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51` (`suricata.sh info`: `INFO image ... 0b51818c4e0a 7.0.17`), run on the DGX through `$SRG/skills/suricata-rule-generator/scripts/{suricata.sh,test_rule.sh}` (SRG = `~/workspace/montimage-projects/srg-attack-us26-b3r`, commit b2b91ce). Checksum mode none (the default).
- Containers: `SRG_DOCKER_LABEL=attack-us26-b3r-suricata-g2=1` (the wrapper needs key=value, so the requested label is the key and `1` the value), `SRG_MAX_CONTAINERS=3`.
- Skill: `skills/suricata-rule-generator` 1.10.0 of the re-run worktree, run unattended. The design choices below were taken without asking.
- Status: all 8 captures have a rule; every test_rule.sh gate RESULT PASS; profiles RESULT PASS; check_attack_signal RESULT PASS.

## Fairness statement
- **Given:** the 8 G2 technique ids and their metadata lines (group, capture, tactic, technique, sub, origin, attack, protocol, tool).
- **Looked at:** the improved skill (SKILL.md, references attack-signal, lab-traffic, rule-syntax, final-report) and its scripts' `--help`; the G2 lab README (`examples/2026-12-06-attack-us26-batch3-rerun/lab/shared/G2/README.md`); the G2 lab traces and their sidecars (payload strings read with `strings`); the default benign set and the b2 traces as test inputs only; public pages fetched in this run (ATT&CK through `fetch_intel.py`, RFC 5321/3463, Postfix source, coreutils `id.c`, Microsoft Office MIME and HTA pages, ET Open Suricata 7.0.3 rule files).
- **Not touched:** `~/datasets/` on the DGX; any US26 or CSE-CIC-IDS2018 pcap or CSV; the paper's per-technique results; any earlier batch-3 rule, report or result (`examples/2026-12-06-attack-us26-batch3/`, `examples/2026-12-06-engine-limits-us26/`, plugin generator `docs/use-cases/us26-batch3/`); GitHub issues; other writers' work dirs.
- **Accident:** a `shasum 1094*.rules` in `rules-suricata/` listed the names and hashes of other writers' re-run files (1094401 to 1094602). No content was opened and nothing was used. It is recorded under Deviations.

## Lab method and provenance
All attack and benign traces are cyberlab lab captures with a `.provenance.json` sidecar and a passing `verify.json` entry; `test_rule.sh` checked them (`PASS provenance ... lab capture, sha256 ... matches, cyberlab verify N check(s) ok`).

| Trace | Lab | Kind | sha256 (12) | Frames |
|---|---|---|---|---|
| `~/experiments/attack-us26-b3/traces/smtp-delivery/internal-phish.pcap` | smtp-delivery (Postfix 3.7.11, swaks) | real | 7d0f43497743 | 21 |
| `.../smtp-delivery/phish-attachment.pcap` | smtp-delivery | real | b710e72a1cce | 21 |
| `.../smtp-delivery/email-enum.pcap` | smtp-delivery | reimplementation | 3f2086465fb8 | 105 |
| `.../smtp-delivery/email-bomb.pcap` | smtp-delivery | real | 10a3b44d2653 | 2101 |
| `.../smtp-delivery/benign-mail.pcap` | smtp-delivery | real, benign | 06113223183b | 21 |
| `.../http-delivery/driveby-html-compiler.pcap` | http-delivery (Apache 2.4.71, curl) | reimplementation | ec8dab1e71c2 | 20 |
| `.../http-delivery/driveby-exe-download.pcap` | http-delivery | reimplementation | 72ef31fb551d | 20 |
| `.../http-delivery/webshell.pcap` | http-delivery | reimplementation | e4b3625213be | 28 |
| `.../http-delivery/phish-link-download.pcap` | http-delivery | reimplementation | 3fc39a345ab9 | 20 |
| `.../http-delivery/benign-browse.pcap` | http-delivery | real, benign | 961e9ecc056c | 30 |
| benign-noise `win-keepalive`, `tls-retry-reset`, `tls-retry-reset-nat`, `browser-cdn-burst`, `dns`, `rdp`, `smb`, `internet-scan` (`~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/`) | benign-noise | lab capture | 147da406c508, b1d3d022d854, 9ca2a98ae898, 78de9bf19e02, 1d113e5ef945, c78cfbf63541, c92490b5f4f9, 9d7d5bc3b8e4 | 74, 36, 180, 190, 20, 30, 42, 45 |
| look-alikes `dns-cdn`, `rdp-tls`, `tls-nosni`, `http-exe-download` (`~/experiments/attack-us26-b3r/traces/benign-lookalikes/`) | us26-improve-labs-benign | lab capture | 2c8715dff03d, a049bfbd09f0, 1be8ccb3501b, 6ca344f31951 | 24, 70, 45, 30 |
| b2 `samba-ad/benign`, `samba-ad/psexec`, `forced-auth/benign`, `forced-auth/fixed-challenge`, `loic/http`, `loic/benign` (`~/experiments/attack-us26-b2/refresh/labs/*/out/`) | b2 labs | lab capture | f381a0104c06, 7e3361542465, b18c55305595, 7b449a15a8b4, bece6d2fc212, 23229ba10642 | 159, 167, 58, 44, 1200, 50 |

- The b2 benign-noise and b2 real traces were taken from the lab `out/` dirs, not from `refresh/traces/`: only the `out/` copies have the `verify.json` that `test_rule.sh` requires. Same files, same sha256 checks.
- No extra trace was generated, so `lab/suricata/G2/` was not created.
- Protocol-column assumptions: T1667 says TCP, so its rule uses a `tcp` header on port 25 and raw stream content. T1566.002 has no protocol, so its rule targets the HTTP payload fetch modelled by the lab (the mail is covered by the SMTP rules).
- HOME_NET: every rule uses `any any` addresses, so no `--var` was needed (vars `HOME_NET=any EXTERNAL_NET=any` on every run).

## Per-technique results
Gating benign set for every file: benign-mail, benign-browse, 8 benign-noise scenarios, the 3 or 4 look-alikes run as `--benign` (all 4, except `http-exe-download` as `--extra` for the file-download-policy rules), and 6 b2 traces, so 19 or 20 traces with 0 alerts each. Other G2 attack traces ran as `--extra` (cross-alerts below).

| Capture | Rule ids | Strength | Attack alerts (lab trace) | Benign alerts (gating: 2 G2 benign + 12 default scenarios + 6 b2) | Look-alike / extra | Gate |
|---|---|---|---|---|---|---|
| T1534-Internal_Spear-phishing-SMTP | 1094450 | heuristic | 1 (internal-phish) | 0 on 20 | other G2 attack traces 0 | PASS (iter 2) |
| T1566.001-Phishing-SMTP | 1094455, 1094456 | policy; class file-download-policy | 1 + 1 (phish-attachment) | 0 on 19 | http-exe-download `--extra` 0/0; other G2 0 | PASS (iter 1) |
| T1566.002-Phishing | 1094460 | heuristic; class file-download-policy | 1 (phish-link-download) | 0 on 20 (http-exe-download gating) | other G2 0 | PASS (iter 1) |
| T1589.002-Gather_Victim_Identity_Information-SMTP | 1094465 | threshold | 3 (email-enum, 5 rejects, count 2) | 0 on 20 | other G2 0 | PASS (iter 2) |
| T1667-Email_Bombing-TCP | 1094470 | threshold | 1 (email-bomb, threshold type both) | 0 on 20 | other G2 0 | PASS (iter 1; re-run iter 3 after a comment-only edit, same counts) |
| T1189-Drive-by_Compromise-HTTP1 | 1094475 | policy; class file-download-policy | 1 (driveby-html-compiler) | 0 on 19 | http-exe-download `--extra` 0; other G2 0 | PASS (iter 1) |
| T1189-Drive-by_Compromise-HTTP2 | 1094480 | policy; class file-download-policy | 1 (driveby-exe-download) | 0 on 19 | http-exe-download `--extra` 2 (base rate); phish-link-download 1 (also an .exe); other G2 0 | PASS (iter 1) |
| T1505.003-Server_Software_Component-HTTP | 1094485, 1094486, 1094487 | signature (1094485); heuristic (1094486, 1094487) | 2 / 2 / 1 (webshell) | 0 on 20 | other G2 0 | PASS (iter 2; re-run iter 3 after a comment-only edit, same counts) |

Iterations: iteration 1 failed three gates. 1094450 gave 0 alerts because Suricata 7.0.17 `file.data` does not hold a non-MIME SMTP body; it moved to raw stream content. 1094465 gave 0 alerts because a raw stream rule matched once per flow; it moved to `tcp-pkt`, verified with a debug replay (5 matches without the filter). 1094487 gave 0 alerts because the PCRE wanted a separator after `cat%20`; the regex was fixed. Each passed on iteration 2. The debug rules used sids 1094510 to 1094518 in `dbg.rules` in the work dir only.

**Profiles** (`test_rule.sh --profiles rule-test`, attack + own G2 benign from `~/experiments/attack-us26-b3/labs/G2/<lab>/out/`): RESULT PASS for all 8 files (checksum-bad and pcapng, `-k none` and default). The original G2 lab traces carry offloaded (bad) TCP checksums: in Suricata's default `checksum-checks: auto` mode every rule except 1094470 gave 0 alerts on the original trace (`NOTE profile original default(checksum-checks auto)`). **The evaluation needs `-k none`** for these lab traces.

## How the attack works and how the rule detects it

### Rule 1094450 — T1534 internal spearphishing (SMTP)

**Attack.** An attacker who controls one internal mailbox (mallory@lab.test) uses the organisation's own mail server to send a colleague (alice@lab.test) a message that urges them to "verify" their mailbox through a link. The link leads to a credential-harvest page, so the attacker gains a second account from inside the trust boundary.

**Signal.** SMTP, client to server, the reassembled message stream after DATA: an http(s) URL whose host is a dotted-quad IPv4 literal and whose path holds a credential-page word (login, logon, sign-in, verify, password, owa). Ordinary internal mail links to named intranet or SaaS hosts; a phishing page parked on a throwaway server is reached by its IP.

**Rule logic.** `alert smtp any any -> any any`, `flow:to_server,established`, raw stream `content:"http"; nocase;` and a PCRE for the IP-literal URL plus credential word. Suricata 7.0.17 `file.data` did not expose this non-MIME body (0 alerts in iteration 1), so the rule inspects the raw stream. Addresses stay `any`: internal-to-internal cannot be enforced with one `--var` for both the lab subnet and the benign-noise subnet.

**Look-alikes.** Mail that links to an appliance or intranet login by IP (printer, NAS, router, monitoring console: "log in at http://10.0.0.5/login") matches the shape. The rule does not tell it apart. It was silent on the benign swaks mail, the 12 default scenarios and the b2 traces.

**Evasions.** Missed: a hostname instead of an IP, URL shorteners, an HTML-only body with quoted-printable or base64 encoding that splits the URL, a link without one of the path words, SMTP over TLS (STARTTLS, port 465), and internal webmail or Exchange MAPI traffic that never crosses SMTP.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1534/ — internal spearphishing from a compromised account to other users of the same organisation
- Detection: none found — searched: rules.emergingthreats.net open Suricata 7.0.3 emerging-smtp, emerging-info and emerging-hunting rules for internal phishing or IP-literal links in mail

**References.**
- ATT&CK: T1534 https://attack.mitre.org/techniques/T1534/ — Internal Spearphishing; T1566.002 https://attack.mitre.org/techniques/T1566/002/ — Phishing: Spearphishing Link
- CAPEC: none found — searched: fetch_intel.py was not run with --capec in this run; no CAPEC page was fetched
- CVE: none found — searched: the ATT&CK technique pages fetched in this run name no CVE; the attack exploits no vulnerability

### Rules 1094455 and 1094456 — T1566.001 spearphishing attachment (SMTP)

**Attack.** The attacker mails the victim an invoice-themed message with a macro-enabled Word document (invoice-884213.docm) attached. If the victim opens it and enables content, its VBA macro runs and gives the attacker a foothold.

**Signal.** SMTP, client to server: a MIME part whose Content-Type is a macro-enabled Office type `application/vnd.ms-*.macroEnabled.12` (1094455), or an attachment whose decoded file name ends in a macro-enabled extension .docm/.dotm/.xlsm/.xltm/.xlam/.pptm/.ppsm/.potm/.ppam/.sldm (1094456). Macro-enabled formats are a small share of business mail and are the usual carrier of malicious macros. The rule is a file-type policy, not proof of malice.

**Rule logic.** 1094455: `alert smtp`, `flow:to_server,established`, `content:"Content-Type|3a|"; nocase;` then `application/vnd.ms-` within 40 and `macroEnabled.12` within 40. 1094456: `file.name; content:"m"; endswith; pcre:"/\.(?:doc|dot|xls|xlt|xla|ppt|pps|pot|ppa|sld)m$/i"` on Suricata's SMTP MIME file name.

**Look-alikes.** Legitimate macro workbooks and templates sent by finance or engineering teams fire both rules. This is the base rate of a policy rule. `http-exe-download` (class scenario, run as `--extra`) gave 0 alerts because it is HTTP, not SMTP.

**Evasions.** Missed: macros inside .doc/.xls (OLE2, non-macroEnabled names), macros in a zip, ISO or password-protected archive, renamed files with a generic type and a .doc name, links to the document (T1566.002), and SMTP over TLS.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/001/ — spearphishing with a malicious attachment
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-info.rules — ET INFO 2019615 to 2019617 "Office Document Containing AutoOpen Macro Via smtp" and 2003325 "SMTP Executable attachment" detect macro or executable attachments in SMTP

**References.**
- ATT&CK: T1566.001 https://attack.mitre.org/techniques/T1566/001/ — Phishing: Spearphishing Attachment
- CAPEC: none found — searched: fetch_intel.py was not run with --capec in this run; no CAPEC page was fetched
- CVE: none found — searched: the ATT&CK technique pages fetched in this run name no CVE; the attack exploits no vulnerability

### Rule 1094460 — T1566.002 spearphishing link payload (HTTP)

**Attack.** A spearphishing mail sends the victim to a cloned login portal that offers "invoice.pdf". The real file is invoice.pdf.exe, so the click downloads an executable that looks like a document (SEToolkit site clone plus a Metasploit payload in the dataset).

**Signal.** HTTP, client to server, `http.uri`: the last path element ends in a document or image extension followed by an executable or script extension (.pdf.exe, .docx.scr, .jpg.js...), at the end of the path or before a query. Real downloads carry one extension. A double extension exists to hide the real type (T1036.007).

**Rule logic.** `alert http any any -> any any`, `flow:to_server,established`, `http.uri; content:"."; pcre:"/\.(?:pdf|png|pptx?|gif|rtf|docx?|jpe?g|xlsx?|txt)\.(?:exe|scr|pif|com|bat|cmd|vbs|vbe|js|jse|hta|msi|lnk)(?:$|[?#&])/i"`.

**Look-alikes.** Version-numbered names such as `setup.1.2.exe` do not match, because the list holds no digits. `report.txt.js` from a web app bundle could match. `http-exe-download` (plain AppSetup-2.4.1.exe, gating `--benign`) gave 0 alerts.

**Evasions.** Missed: a single-extension payload, a payload inside a zip, a Content-Disposition file name that differs from the URI, HTTPS downloads, and Unicode right-to-left override names.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/002/ — spearphishing link leading to a payload download; https://attack.mitre.org/techniques/T1036/007/ — double file extension
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-hunting.rules — ET HUNTING 2035027 to 2035030 detect double-extension downloads from Discord with the same document/executable extension lists

**References.**
- ATT&CK: T1566.002 https://attack.mitre.org/techniques/T1566/002/ — Phishing: Spearphishing Link; T1036.007 https://attack.mitre.org/techniques/T1036/007/ — Masquerading: Double File Extension
- CAPEC: none found — searched: fetch_intel.py was not run with --capec in this run; no CAPEC page was fetched
- CVE: none found — searched: the ATT&CK technique pages fetched in this run name no CVE; the attack exploits no vulnerability

### Rule 1094465 — T1589.002 email address enumeration (SMTP)

**Attack.** The attacker connects to the target's mail server and, for each guessed address, issues MAIL FROM, RCPT TO and RSET without ever sending a message. The server answers 250 for real mailboxes and 550 5.1.1 for unknown ones, which validates the address list (theHarvester collection plus bulk-email-verifier checking in the dataset).

**Signal.** SMTP, server to client, from port 25 or 587: replies `550` with the enhanced code `5.1.1` (bad destination mailbox). At least 3 such replies to one client within 60 s. A real sender rarely gets an unknown-user reject; an enumerator gets one per wrong guess.

**Rule logic.** `alert tcp-pkt any [25,587] -> any any`, `flow:to_client,established`, `content:"550"; content:"5.1.1"; distance:1; within:6;`, `detection_filter:track by_dst, count 2, seconds 60`. A stream rule matched only once per flow (iteration 1: 0 alerts with the filter), so the rule inspects packets: 5 rejects give 3 alerts.

**Look-alikes.** A list server or outbound relay delivering to a stale list gets many 550 5.1.1 replies from remote MX hosts (by_dst = that relay). A user mistyping one address gets one. The rule does not tell the relay case apart; restrict the server side to `$SMTP_SERVERS` and the client to `$EXTERNAL_NET` when deploying.

**Evasions.** Missed: fewer than 3 wrong guesses per minute (slow enumeration), servers that accept every recipient (catch-all) or answer only after DATA, VRFY/EXPN probing with 252 replies, reject codes without 5.1.1 (550 without enhanced status codes), and SMTP over TLS.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1589/002/ — gathering and validating victim email addresses
- Detection: https://www.rfc-editor.org/rfc/rfc5321.txt — section 7.3 "VRFY, EXPN, and Security" (lines 4237 to 4263) discusses address harvesting through mailbox verification and the 550 reply

**References.**
- ATT&CK: T1589.002 https://attack.mitre.org/techniques/T1589/002/ — Gather Victim Identity Information: Email Addresses
- CAPEC: none found — searched: fetch_intel.py was not run with --capec in this run; no CAPEC page was fetched
- CVE: none found — searched: the ATT&CK technique pages fetched in this run name no CVE; the attack exploits no vulnerability

### Rule 1094470 — T1667 email bombing (TCP/25)

**Attack.** The attacker floods one victim's mailbox with a burst of messages (here swaks sends 100 messages to alice@lab.test in about 4.5 s, each on a new SMTP connection), burying real mail and disrupting work.

**Signal.** TCP to port 25, client to server: the `MAIL FROM:` command that opens each message transaction, at least 30 from one source within 60 s. An ordinary client submits a few messages a minute; a bomber opens a transaction every few tens of milliseconds. The capture's protocol column is TCP, so the rule uses a tcp header and raw stream content, not the SMTP parser.

**Rule logic.** `alert tcp any any -> any 25`, `flow:to_server,established`, `content:"MAIL FROM|3a|"; nocase;`, `threshold:type both, track by_src, count 30, seconds 60` (one alert per source per 60 s once 30 transactions are seen).

**Look-alikes.** A legitimate relay, smarthost or bulk sender (newsletter platform, ticketing system) sending to the MX can exceed 30 messages a minute from one IP. The rule does not tell it apart; exempt `$SMTP_SERVERS` and known relays as sources. None of the default scenarios carry SMTP.

**Evasions.** Missed: a distributed bomb (list-subscription bombing, where many legitimate list servers each send a few mails), a rate below 30 per minute, submission on 587 or 465 (TLS), and pipelining many transactions in one segment is still counted once per inspected chunk.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1667/ — flooding targeted addresses with a large volume of mail
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-info.rules — ET INFO 2000328 "Outbound Multiple Non-SMTP Server Emails" counts `mail from:` per source with a threshold

**References.**
- ATT&CK: T1667 https://attack.mitre.org/techniques/T1667/ — Email Bombing
- CAPEC: none found — searched: fetch_intel.py was not run with --capec in this run; no CAPEC page was fetched
- CVE: none found — searched: the ATT&CK technique pages fetched in this run name no CVE; the attack exploits no vulnerability

### Rule 1094475 — T1189 drive-by, HTML Application (HTTP1)

**Attack.** A web page the victim browses serves an HTML Application (HTA) disguised as a Flash update. IE or mshta runs it outside the browser sandbox and its VBScript creates WScript.Shell to run commands (the dataset tool, Shadyantra, builds such HTA payloads).

**Signal.** HTTP, server to client, `file.data`: the `<hta:application` element and a `WScript.Shell` object in one response body. HTA is a Windows program format, not web content. An HTA that instantiates a shell is a code-execution payload whenever it crosses the wire.

**Rule logic.** `alert http any any -> any any`, `flow:to_client,established`, `file.data; content:"<hta|3a|application"; nocase; content:"WScript.Shell"; nocase;`.

**Look-alikes.** Legitimate HTA tools delivered from an intranet (old admin front ends) fire. This is the policy base rate. `http-exe-download` (class scenario, `--extra`) gave 0 alerts.

**Evasions.** Missed: script obfuscation that builds "WScript.Shell" from pieces, HTAs without that object (ActiveXObject or JScript variants), HTTPS delivery, and mshta fetching a remote .hta by URL from a document.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — drive-by compromise through a visited web page; https://attack.mitre.org/techniques/T1218/005/ — mshta executing HTA files
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-info.rules — ET INFO 2022520 "Possible HTA Application Download" flags requests for .hta files

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise; T1218.005 https://attack.mitre.org/techniques/T1218/005/ — System Binary Proxy Execution: Mshta
- CAPEC: none found — searched: fetch_intel.py was not run with --capec in this run; no CAPEC page was fetched
- CVE: none found — searched: the ATT&CK technique pages fetched in this run name no CVE; the attack exploits no vulnerability

### Rule 1094480 — T1189 drive-by, executable download (HTTP2)

**Attack.** A page the victim browses redirects at once (meta refresh) to a Windows executable, so the browser downloads the attacker's program without the user asking for it.

**Signal.** HTTP, server to client, `file.data` starting with `MZ`, the DOS header of a Windows executable. The rule is a file-download policy: any executable fetched over clear-text HTTP fires, malicious or not. The lab stub has no PE header, so ET's MZ plus `PE\0\0` check would not apply.

**Rule logic.** `alert http any any -> any any`, `flow:to_client,established`, `file.data; content:"MZ"; startswith;`.

**Look-alikes.** Every executable download over HTTP fires: installers, updaters, driver packages. `http-exe-download` (class scenario, `--extra`) gave 2 alerts, its two .exe downloads. This is the policy base rate. It also fires on the T1566.002 trace (invoice.pdf.exe), by design.

**Evasions.** Missed: HTTPS, executables inside zip/ISO/MSI containers, and encoded or XOR-ed second stages.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — drive-by compromise delivering code to a browsing user
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-info.rules — ET INFO 2018959 "PE EXE or DLL Windows file download HTTP" matches MZ at the start of file.data

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise
- CAPEC: none found — searched: fetch_intel.py was not run with --capec in this run; no CAPEC page was fetched
- CVE: none found — searched: the ATT&CK technique pages fetched in this run name no CVE; the attack exploits no vulnerability

### Rules 1094485, 1094486 and 1094487 — T1505.003 web shell (HTTP)

**Attack.** The attacker has placed a web shell (a server-side script) on the web server and drives it with HTTP requests that carry a shell command in a `cmd` parameter (`?cmd=id`, `?cmd=whoami`, POST `cmd=cat /etc/passwd`). The script runs the command and returns its output in the response (Metasploit command shells in the dataset).

**Signal.** HTTP, server to client: a response body that starts with Unix `id` output `uid=0(root) gid=0(root)` (any number and name) (1094485). Client to server: a `cmd=` parameter whose value is a Unix recon command (id, whoami, uname, pwd, ifconfig, netstat, cat, ls), in the URI (1094486) or in the urlencoded body (1094487). A web page does not begin with process credentials, and a web application does not take shell commands as parameters.

**Rule logic.** 1094485: `flow:to_client,established; file.data; content:"uid="; startswith; content:" gid="; distance:0; within:40; pcre:"/^uid=\d+\([^)]*\) gid=\d+/"`. 1094486: `flow:to_server,established; http.uri; content:"cmd="; nocase;` plus a PCRE on the value. 1094487: the same on `http.request_body`.

**Look-alikes.** A tutorial or man page about `id` puts the output in the middle of a page, not at the start of the body, so 1094485 stays silent on it. 1094486/7 fire on admin tools that legitimately pass `cmd=ls` (some router or NAS diagnostic pages). They were silent on all benign and default traces.

**Evasions.** Missed: other parameter names (`c=`, `exec=`), encoded or encrypted commands (China Chopper, Godzilla), commands not in the list, output that does not start with `id` output, and HTTPS.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1505/003/ — web shells for persistent access to web servers
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-attack_response.rules — GPL 2101882 and 2100498 "id check returned" match `uid=` and ` gid=` in responses; https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-web_server.rules — ET 2017734 and 2022348 match `cmd=` web shells

**References.**
- ATT&CK: T1505.003 https://attack.mitre.org/techniques/T1505/003/ — Server Software Component: Web Shell
- CAPEC: none found — searched: fetch_intel.py was not run with --capec in this run; no CAPEC page was fetched
- CVE: none found — searched: the ATT&CK technique pages fetched in this run name no CVE; the attack exploits no vulnerability

## Rules by strength
| Rule | Strength | Class | Look-alike scenarios | Look-alike estimate |
|---|---|---|---|---|
| 1094485 | signature | — | — | — |
| 1094450 | heuristic | — | — | Mail that links to an appliance or intranet login page by IP (printers, NAS, routers, monitoring consoles); in an enterprise, a few messages a week, mostly from IT. |
| 1094460 | heuristic | file-download-policy | http-exe-download 0 (--benign) | Double-extension names in legitimate downloads are rare (a few a month at most, e.g. `notes.txt.js` assets); the extension list holds no digits, so versioned installers do not match. |
| 1094486 | heuristic | — | — | Admin or diagnostic web pages that pass `cmd=ls` or `cmd=uname` as a parameter (some routers, NAS, CI dashboards); rare outside such tools. |
| 1094487 | heuristic | — | — | Same as 1094486 for POST forms of such admin tools; rare. |
| 1094465 | threshold | — | — | Outbound relays and list servers delivering to stale addresses get many 550 5.1.1 replies from remote MX hosts (by_dst = the relay): daily on a mail relay sending newsletters; a user mistyping one address stays under 3. |
| 1094470 | threshold | — | — | Legitimate relays, smarthosts and bulk senders (ticketing systems, newsletter platforms) can exceed 30 messages a minute from one IP to the MX: every busy relay, many times a day unless exempted. |
| 1094455 | policy | file-download-policy | http-exe-download 0 (--extra) | — |
| 1094456 | policy | file-download-policy | http-exe-download 0 (--extra) | — |
| 1094475 | policy | file-download-policy | http-exe-download 0 (--extra) | — |
| 1094480 | policy | file-download-policy | http-exe-download 2 (--extra) | — |

## Checks
| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Image | `suricata.sh info` | `INFO image jasonish/suricata:7.0.17@sha256:6f915ca6... 0b51818c4e0a 7.0.17` | — |
| Feasibility | `suricata.sh keywords` (file.data, file.name, http.uri, http.request_body, startswith, detection_filter, threshold) / `probe` | all keywords present; smtp flows=1 tx=2 (internal-phish, phish-attachment), smtp flows=100 tx=200 (email-bomb), smtp flows=1 tx=11 (email-enum), http flows=3 tx=3 (webshell) | SUPPORTED |
| Provenance | `test_rule.sh` | lab capture + sha256 + cyberlab verify for every gating trace | PASS |
| Lint | `test_rule.sh` | N rules loaded = rules in file, 0 failed, for all 8 files | PASS |
| Runtime | `test_rule.sh` | exit 0, packets read > 0 on every trace | PASS |
| Detection | lab attack traces | see per-technique table | PASS |
| False positives | 19-20 gating benign traces per file | 0 alerts | PASS |
| Regression / `tests/` registration | `register_test.sh`, `regression.sh` | not run: the batch layout has no `tests/`, and the orchestrator commits | UNTESTED (deviation) |
| Existing-rule search | ET Open Suricata 7.0.3 emerging-info, -hunting, -attack_response, -web_server, -smtp (fetched) | related rules cited per technique as detection sources; not replayed | — |
| Profiles | `test_rule.sh --profiles rule-test` | PASS for all 8; original traces need `-k none` | PASS |
| External traces | — | none used (no public pcap) | — |
| Attack-signal check | `check_attack_signal.py --report <this> --rule <8 files> --require-strength` | RESULT PASS | PASS |

## No-rule captures
None. Every G2 capture has a defensible network signal in its lab traffic. The weak ones are labelled as such: T1534 is heuristic, T1589.002 and T1667 are threshold rules, and T1566.001 and both T1189 captures are file-download policy rules.

## Artifacts
- Rules: `examples/2026-12-06-attack-us26-batch3-rerun/rules-suricata/` 1094450.T1534-Internal_Spear-phishing-SMTP.rules, 1094455.T1566.001-Phishing-SMTP.rules, 1094460.T1566.002-Phishing.rules, 1094465.T1589.002-Gather_Victim_Identity_Information-SMTP.rules, 1094470.T1667-Email_Bombing-TCP.rules, 1094475.T1189-Drive-by_Compromise-HTTP1.rules, 1094480.T1189-Drive-by_Compromise-HTTP2.rules, 1094485.T1505.003-Server_Software_Component-HTTP.rules.
- DGX work dir: `~/experiments/attack-us26-b3r/rulegen/suricata-G2/` (`rules/` copies, `run.sh`, `prof.sh`, `dbg.rules`, `evidence/<file>/iter-<n>/` and `evidence/<file>/profiles/` with summary.txt, lint.log, alerts.json).

## Limits and assumptions
- The SMTP lab marker content (`/owa/login`, `invoice-884213`, `shell.cgi`, `payload.exe`, `update.hta`, swaks X-Mailer, user agents, `Host: victim`) is not used by any rule.
- The lab HTA and web-shell traces are reimplementations of documented behaviour, not tool output. Shadyantra's GitHub page returned 404 in this run, so no tool constant was citable and no T1189 rule is `signature`.
- The exe stubs are `MZ` plus text with no PE header. 1094480 matches `MZ` at body start only; ET 2018959's `PE\0\0` check would miss these stubs.
- All rules use `any` addresses. A deployment should scope them to `$SMTP_SERVERS`, `$HTTP_SERVERS`, `$HOME_NET` and `$EXTERNAL_NET`, and exempt relays from 1094465 and 1094470.
- Thresholds were chosen from typical client behaviour, not from the trace: 3 rejects in 60 s, and 30 transactions in 60 s.
- Nothing inside TLS is visible: STARTTLS, 465 and HTTPS variants are missed.

## Deviations
- Skill Steps 0 (git sync, `next-sid`), 7 (`register_test.sh`, `regression.sh`) and 9 (PR) were skipped: no git per the task, the sid range was assigned (1094450 to 1094519), and the batch layout has no `rules/` and `tests/`.
- Several alerting rules per capture file, tested with `--sid a,b[,c]` as the improved `test_rule.sh` allows.
- `--label` takes key=value, so the requested label became `attack-us26-b3r-suricata-g2=1`.
- b2 traces were read from `refresh/labs/*/out/` (with `verify.json`) instead of `refresh/traces/` (no `verify.json`).
- One shell command listed `rules-suricata/1094*.rules` with a glob and printed other writers' file names and hashes (no content opened, nothing used).
- CAPEC was not looked up (`--capec` not run). The References say so.
- The existing ET rules were cited, not replayed on the lab traces.
