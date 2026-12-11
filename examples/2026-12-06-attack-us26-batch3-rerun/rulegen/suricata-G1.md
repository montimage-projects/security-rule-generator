# Suricata G1 rules — US26 batch-3 re-run (#91), writer suricata-G1: PARTIAL

Five captures, five rule files, seven alerting rules (sids 1094401, 1094410, 1094411, 1094420, 1094421, 1094430, 1094440) in `examples/2026-12-06-attack-us26-batch3-rerun/rules-suricata/`. Every rule alerts on its G1 lab attack trace and gives 0 alerts on 40 gated negative traces (12 default-set scenarios + 28 G1/batch-2 lab traces; for the two SMB rule files 39, with the `smb` scenario run as `--extra`, also 0). Status PARTIAL, not COMPLETE, because no git step (tests/ registration, regression) was allowed in this run, 1094430 is a WORKAROUND (raw DCE/RPC header instead of the dcerpc parser), and three captures rest on reimplementation traces (see Uncertainty).

Dataset labelling: unknown — the US26 documentation beyond the capture metadata lines is off-limits under the fairness rule; the rules key on the attack packets.

- **Engine:** Suricata 7.0.17, `jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51` (image id 0b51818c4e0a), arm64 DGX, through `$SRG/skills/suricata-rule-generator/scripts/test_rule.sh` (replay `-k none`, the default). Skill: the improved `suricata-rule-generator` (SRG clone `b2b91ce`), run unattended.
- **Work dir (DGX):** `~/experiments/attack-us26-b3r/rulegen/suricata-G1/` (`brief.md`, `research.md`, `questions.md`, `run.sh`, `evidence/<rule>/iter-1` and `iter-1-profiles`). Containers labelled `attack-us26-b3r-suricata-g1=1`, cap 3.

## Fairness statement
- **Given:** the five G1 capture metadata lines (group, capture, tactic, technique, sub, origin, attack, protocol, tool).
- **Looked at:** the improved skill (SKILL.md, references; `references/feasibility.md` contains measured notes and two example rules on the same batch-3 lab traces, a DRSUAPI raw-header fallback and a Caldera tasking-response rule; I read them as part of the skill. Two of my rule pairs closely follow those snippets: **1094430/1094431** use the same raw-header-plus-flowbits shape as the skill's DRSUAPI fallback (my changes: opnum 17 DRSAddEntry added from the mimikatz source, different flowbit and sids); **1094411/1094412** use the same request-flowbit plus base64-decoded response shape as the skill's Caldera tasking rule (my changes: decode size 65535, pcre tolerates spaces around the colon, "net1" and ".exe" variants dropped). The other rules were designed from the sources below; the G1 lab README (`lab/shared/G1/README.md`) and the G1 lab traces (tshark listing, Suricata probe/eve); the batch-2 refresh labs, the benign-noise and look-alike traces; public sources fetched in this run (listed per rule).
- **Not touched:** `~/datasets/` on the DGX; any US26 or CSE-CIC-IDS2018 pcap/CSV; the paper's per-technique results; earlier batch-3 rules, reports, evidence or results (`examples/2026-12-06-attack-us26-batch3/{rules,mmt-rules,rules-suricata,rulegen,evidence,report.md}`), `examples/2026-12-06-engine-limits-us26/`, the plugin generator's `docs/use-cases/us26-batch3/`, GitHub issues; other writers' work dirs. A directory listing of `rules-suricata/` showed other writers' file names (sids 1094450+); none was opened.

## Lab method and provenance
No new trace was generated: the batch-3 G1 labs cover all five captures.
- G1 lab `samba-ad` (real Samba 4.19.5 AD DC, `ubuntu:24.04@sha256:168a88cc…`; impacket 0.12.0 / smbclient client on `debian:12-slim@sha256:734a72b3…`; cyberlab v1.8.0, `~/experiments/attack-us26-b3/labs/G1/samba-ad/out/`): `smb-collection` (real, 3372a2ead7fa, 137 frames), `smb-collection-benign` (real, 6d782c54bc42), `winreg-modify` (real, 1821380090b8), `winreg-query` (real, 026dbed614c7), `dcshadow` (**reimplementation** of mimikatz's wire requests, 4bcffcffa869), `gpo-discovery` (**reimplementation** with real ldapsearch/smbclient, 2d59ee6b13ca), `benign` (real, 166bd42243e2).
- G1 lab `caldera-http` (**reimplementation** of the Sandcat HTTP contract @1a68819): `caldera-beacon` (65e076601645), `http-browse` (real, da6eae5cba9c).
- Default benign set: `~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/` (8 scenarios; the copies in `traces/benign-noise/` have no verify.json, so the lab out dir was used) and `~/experiments/attack-us26-b3r/traces/benign-lookalikes/` (4 look-alikes). Batch-2 negatives from `~/experiments/attack-us26-b2/refresh/labs/{samba-ad,forced-auth,loic}/out/`.
- All 41 traces (1 attack + 40 negatives per run): `PASS provenance … lab capture … cyberlab verify … ok` (iter-1 `summary.txt`). HOME_NET/EXTERNAL_NET: not used by any rule.
- Capture profiles: `--profiles rule-test` on each rule's attack trace and same-lab benign traces, with the profiles already in the lab `out/profiles/` (no `--cyberlab`, to avoid writing into the shared lab): RESULT PASS for all five. Every G1 attack trace gives 0 alerts in Suricata's default `checksum-checks: auto` mode and the expected alerts with `-k none` (NOTE profile: the lab captures carry offloaded checksums). **The evaluation must replay with `-k none`.**

## Per-technique results
| Capture | Rule file | Sids | Strength | Attack trace (alerts) | Same-lab benign | 12 default-set scenarios | Other negatives (G1 + batch 2) | Gate |
|---|---|---|---|---|---|---|---|---|
| T1039-Data_from_Network_Shared_Drive-SMB | 1094401.T1039-Data_from_Network_Shared_Drive-SMB.rules | 1094401 | threshold | smb-collection: 1 | smb-collection-benign 0, benign 0 | 11 attached: 0; smb (--extra): 0 | 28 traces (8 other G1, 20 batch 2): 0 | RESULT PASS |
| T1087.002-Account_Discovery-HTTP | 1094410.T1087.002-Account_Discovery-HTTP.rules | 1094410, 1094411 (+ helper 1094412) | signature, signature | caldera-beacon: 5 / 1 | http-browse 0 / 0 | 12 attached: 0 / 0 | 28 traces (8 other G1, 20 batch 2): 0 / 0 | RESULT PASS |
| T1112-Modify_Registry-WINREG | 1094420.T1112-Modify_Registry-WINREG.rules | 1094420, 1094421 | policy, policy | winreg-modify: 1 / 1 | winreg-query 0 / 0, benign 0 / 0 | 11 attached: 0; smb (--extra): 0 / 0 | 28 traces (8 other G1, 20 batch 2): 0 | RESULT PASS |
| T1207-Rogue_Domain_Controller-DCERPC | 1094430.T1207-Rogue_Domain_Controller-DCERPC.rules | 1094430 (+ helper 1094431) | policy | dcshadow: 1 | benign 0 | 12 attached: 0 | 28 traces (8 other G1, 20 batch 2): 0 (incl. dcsync, dcsync-nopriv) | RESULT PASS |
| T1615-Group_Policy_Discovery-TCP | 1094440.T1615-Group_Policy_Discovery-TCP.rules | 1094440 | heuristic | gpo-discovery: 1 | benign 0 | 12 attached: 0 | 28 traces (8 other G1, 20 batch 2): 0 | RESULT PASS |

Default-set scenarios (each 0 alerts for every sid): win-keepalive, tls-retry-reset, tls-retry-reset-nat, browser-cdn-burst, dns, rdp, internet-scan, smb (attached for 1094410/11, 1094430, 1094440; `--extra` for 1094401, 1094420/21 per the "never attached to SMB rules" row), dns-cdn, rdp-tls, tls-nosni, http-exe-download (attached for all; no rule carries a class tag). The scenario decisions and strengths were written to `research.md` before the first test run.

No-rule captures: none. Decided-against signals (no rule): the LDAP add of an nTDSDSA object in `dcshadow` (the mimikatz source adds nTDSDSA through DRSAddEntry, not LDAP: the lab disagrees with the source, the source wins); the SYSVOL `GPT.INI` read in `gpo-discovery` (every domain client reads it); decoy file names in `smb-collection` (lab content).

## Rules by strength
| Rule | Strength | Class | Look-alike scenarios | Look-alike estimate |
|---|---|---|---|---|
| 1094410 | signature | — | — | — |
| 1094411 | signature | — | — | — |
| 1094440 | heuristic | — | — | admin tooling that lists all GPOs by class: GPMC console, RSAT Get-GPO -All, AD audit/backup tools (PingCastle-like, GPO backup scripts) when they use unsealed LDAP; a few searches a day per admin host, near zero from ordinary clients (the GP client searches by distinguishedName) |
| 1094401 | threshold | — | — | any client that opens 5+ files on a share within a minute: Explorer folder copies, thumbnail/preview generation, roaming profiles and folder redirection at logon, backup and sync agents, build servers; on a file server this is many alerts per hour |
| 1094420 | policy | — | — | — |
| 1094421 | policy | — | — | — |
| 1094430 | policy | — | — | — |

## Results per trace (default benign set, 12 scenarios)
All lab captures (cyberlab), `RESULT PASS` in every rule's iter-3 run. Columns give the alert count per sid and how the scenario ran.

| Scenario | Lab | sha256 | Frames | 1094401 | 1094410 / 1094411 | 1094420 / 1094421 | 1094430 | 1094440 |
|---|---|---|---|---|---|---|---|---|
| win-keepalive | `attack-us26-b2/refresh/labs/benign-noise/out/` | 147da406c508 | 74 | 0 (attached) | 0 / 0 (attached) | 0 / 0 (attached) | 0 (attached) | 0 (attached) |
| tls-retry-reset | `attack-us26-b2/refresh/labs/benign-noise/out/` | b1d3d022d854 | 36 | 0 (attached) | 0 / 0 (attached) | 0 / 0 (attached) | 0 (attached) | 0 (attached) |
| tls-retry-reset-nat | `attack-us26-b2/refresh/labs/benign-noise/out/` | 9ca2a98ae898 | 180 | 0 (attached) | 0 / 0 (attached) | 0 / 0 (attached) | 0 (attached) | 0 (attached) |
| browser-cdn-burst | `attack-us26-b2/refresh/labs/benign-noise/out/` | 78de9bf19e02 | 190 | 0 (attached) | 0 / 0 (attached) | 0 / 0 (attached) | 0 (attached) | 0 (attached) |
| dns | `attack-us26-b2/refresh/labs/benign-noise/out/` | 1d113e5ef945 | 20 | 0 (attached) | 0 / 0 (attached) | 0 / 0 (attached) | 0 (attached) | 0 (attached) |
| rdp | `attack-us26-b2/refresh/labs/benign-noise/out/` | c78cfbf63541 | 30 | 0 (attached) | 0 / 0 (attached) | 0 / 0 (attached) | 0 (attached) | 0 (attached) |
| internet-scan | `attack-us26-b2/refresh/labs/benign-noise/out/` | 9d7d5bc3b8e4 | 45 | 0 (attached) | 0 / 0 (attached) | 0 / 0 (attached) | 0 (attached) | 0 (attached) |
| smb | `attack-us26-b2/refresh/labs/benign-noise/out/` | c92490b5f4f9 | 42 | 0 (excluded, --extra) | 0 / 0 (attached) | 0 / 0 (excluded, --extra) | 0 (attached) | 0 (attached) |
| dns-cdn | `attack-us26-b3r/traces/benign-lookalikes/` | 2c8715dff03d | 24 | 0 (attached) | 0 / 0 (attached) | 0 / 0 (attached) | 0 (attached) | 0 (attached) |
| rdp-tls | `attack-us26-b3r/traces/benign-lookalikes/` | a049bfbd09f0 | 70 | 0 (attached) | 0 / 0 (attached) | 0 / 0 (attached) | 0 (attached) | 0 (attached) |
| tls-nosni | `attack-us26-b3r/traces/benign-lookalikes/` | 1be8ccb3501b | 45 | 0 (attached) | 0 / 0 (attached) | 0 / 0 (attached) | 0 (attached) | 0 (attached) |
| http-exe-download | `attack-us26-b3r/traces/benign-lookalikes/` | 6ca344f31951 | 30 | 0 (attached) | 0 / 0 (attached) | 0 / 0 (attached) | 0 (attached) | 0 (attached) |

Other gated negatives (lab captures, 0 alerts for every sid): G1 `samba-ad` smb-collection (3372a2ead7fa), smb-collection-benign (6d782c54bc42), winreg-modify (1821380090b8), winreg-query (026dbed614c7), dcshadow (4bcffcffa869), gpo-discovery (2d59ee6b13ca), benign (166bd42243e2); G1 `caldera-http` caldera-beacon (65e076601645), http-browse (da6eae5cba9c) — each except the rule's own attack trace; batch-2 `samba-ad` benign (f381a0104c06), dcsync (87298b341850), dcsync-nopriv (ebf970e05ab6), psexec (7e3361542465), qwinsta (5e80d2ec63a0), share-removal (bc36bf0e3be9), trust-discovery (67ce1a7ff2f3); `forced-auth` benign, fixed-challenge, fixed-challenge-smb1, random-challenge, wan-benign, wan-fixed-challenge, wan-fixed-challenge-smb1, wan-random-challenge, wan-stock-challenge; `loic` benign, http, tcp, udp.

## Comparison with existing rules
- **ET Open 2043217 rev 3** "ET MALWARE Golang/Sandcat Plugin Activity (POST)" (emerging-malware.rules, ET Open suricata-7.0.3, https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz): POST, URI `/beacon` bsize 7, UA starting `Go-http-client/`, Accept-Encoding gzip, base64 body `eyJ`, no Referer; `$HOME_NET -> $EXTERNAL_NET`. Replayed with HOME_NET/EXTERNAL_NET any on caldera-beacon: **0 alerts**, http-browse 0 (`evidence/existing-2043217/`): it expects Go's default UA, while the Sandcat build default sets the Chrome/60 UA (sandcat.go line 26). Verdict: new rules add coverage (1094410 on the default UA, 1094411 on the tasking); 2043217 covers agents whose UA was blanked. Cited, not copied.
- No ET Open rule matches the winreg UUID, the DRSUAPI UUID or `groupPolicyContainer`: for 1094401, 1094420/21, 1094430 and 1094440 none found — searched ET Open suricata-7.0.3 for those terms and DCShadow; the post-generation re-check with the rules' content strings found nothing new.

## How the attack works and how the rule detects it

### Rule 1094401 — T1039 Data from Network Shared Drive (SMB)
**Attack.** After gaining credentials, the adversary maps a file share (`net use`, smbclient), lists it and copies the files of interest to the local host to stage them for exfiltration. On the wire this is an SMB session, a tree connect to a disk share, and one CREATE/READ/CLOSE sequence per file.

**Signal.** SMB2 over TCP 445, server to client: Suricata's SMB parser turns each file read on a disk share into a tracked file (named-pipe RPC reads are not files), and the rule counts files delivered to one client: 5 or more in 60 s. Distinctive only by volume: a single document open is one file; a bulk sweep of a share is many. The count is the writer's choice, not a tool constant.

**Rule logic.** `alert smb`, `flow:established,to_client`, `file.name; bsize:>0` (one match per tracked file), `detection_filter:track by_dst, count 4, seconds 60` (alert from the 5th file). Tested: 1 alert on smb-collection (5 files), 0 on smb-collection-benign (its only CREATE, of report.docx at the share root, fails with STATUS_OBJECT_NAME_NOT_FOUND, so no file is read: the README's "one CREATE/READ" does not hold, tshark-checked), benign (1 file read), gpo-discovery (GPT.INI), the RPC-pipe traces (winreg, psexec) and every scenario.

**Look-alikes.** Every legitimate bulk read from a share: folder copies, Explorer previews, roaming profiles, backups, software deployment. The rule cannot tell them apart; it is a threshold rule for triage, not proof of collection.

**Evasions.** Copying fewer than 5 files per minute (slowing down), SMB3 encryption (transform header: the parser sees no file), compressing on the server side and pulling one archive, using another protocol (WebDAV, RDP drive redirection). All missed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1039/ — collecting files from network shares (net use, cmd).
- Detection: https://attack.mitre.org/techniques/T1039/ — DET0410 AN1146: unusual copying of files from mounted SMB shares followed by large transfer.

**References.**
- ATT&CK: T1039 https://attack.mitre.org/techniques/T1039/ — Data from Network Shared Drive
- CVE: none found — searched: attack.mitre.org T1039 page (feature abuse, no vulnerability)

### Rules 1094410 and 1094411 — T1087.002 Account Discovery: Domain Account (Caldera over HTTP)
**Attack.** A Caldera Sandcat agent beacons to its C2 with HTTP POST /beacon carrying a base64 JSON profile; the server answers with base64 JSON whose instructions hold a base64 command such as `net user /domain` or `net group /domain`; the agent runs it and posts the domain account list back. The capture's protocol column is HTTP, so the rules target the C2 channel that carries the discovery (assumption stated).

**Signal.** HTTP, client to server for 1094410: method POST, URI exactly `/beacon` (api.go line 20) and the default Sandcat User-Agent `… Chrome/60.0.3112.113 Safari/537.36` (sandcat.go line 26). Server to client for 1094411: on a /beacon flow, the response body is base64 (`eyJ` = `{"`), and once decoded holds an instruction `command` whose base64 starts with `bmV0IHVzZXI` ("net user") or `bmV0IGdyb3Vw` ("net group"). Distinctive because the URI, the 2017 browser UA on a POST to it, and base64-in-base64 tasking are Sandcat's fixed contract; normal browsing never sends them.

**Rule logic.** 1094410: `alert http`, `flow:established,to_server`, `http.method` "POST", `http.uri` "/beacon" `bsize:7`, `http.user_agent` full UA `bsize:115`. 1094412 (noalert helper) sets `srg.b3r.g1.sandcat` on POST /beacon; 1094411 (`to_client`, `flowbits:isset`) takes `file.data` starting `eyJ`, `base64_decode` + `base64_data`, `content:"command"` and a pcre for the escaped JSON key and the base64 of "net user"/"net group". 5 alerts (one per beacon) and 1 alert (the tasking response) on caldera-beacon; 0 on http-browse and every negative.

**Look-alikes.** An old Chrome 60 browser POSTing to a `/beacon` path (some web analytics beacons use `/beacon` but with modern UAs and non-base64 bodies) for 1094410; none known for 1094411 (base64 JSON with a base64 `net user` command).

**Evasions.** Overriding the UA (`-userAgent` flag, sandcat.go line 61) defeats 1094410 but not 1094411; HTTPS C2 (TLS) defeats both; another contact (TCP, UDP, DNS, websocket); commands starting with something else (`cmd /c net user`, `net1 user`, PowerShell Get-ADUser) defeat 1094411; a beacon response above 64 KB is decoded only in part.

**Sources.**
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/contact/api.go — /beacon POST and base64 request and response bodies.
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/sandcat.go — default User-Agent; https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/execute/execute.go — base64 command field.
- Detection: https://attack.mitre.org/techniques/T1087/002/ — DET0129 AN0363: domain account enumeration with net.exe from non-admin endpoints.

**References.**
- ATT&CK: T1087.002 https://attack.mitre.org/techniques/T1087/002/ — Account Discovery: Domain Account
- CVE: none found — searched: attack.mitre.org T1087.002 page, mitre/sandcat sources (no vulnerability involved)

### Rules 1094420 and 1094421 — T1112 Modify Registry, remote (WINREG)
**Attack.** With admin credentials the adversary uses `reg add \\host\…` (or impacket reg) to open the winreg named pipe over SMB and call MS-RRP: open the hive, create a key, set a value (for persistence such as a Run key, or to weaken defences), possibly delete keys or values.

**Signal.** SMB2 → DCE-RPC on the winreg pipe, client to server: a request on interface 338cd001-2244-31f1-aaaa-900038001003 with opnum 22 BaseRegSetValue (1094420) or opnum 6/7/8 BaseRegCreateKey/DeleteKey/DeleteValue (1094421). Distinctive because remote registry reads (OpenKey 15, QueryValue 17, EnumKey/EnumValue 9/10) never use these opnums: every alert is a remote registry write.

**Rule logic.** `alert smb`, `flow:established,to_server`, `dcerpc.iface:338cd001-…`, `dcerpc.opnum:22` / `dcerpc.opnum:6-8` (the SMB parser tracks the bind and the request on the pipe). 1 + 1 alerts on winreg-modify (CreateKey f112, SetValue f118); 0 on winreg-query (the read-only counterpart), psexec (svcctl), and every negative.

**Look-alikes.** Legitimate remote administration: Group Policy preference tools, SCCM/inventory agents, admins running `reg add \\host`, vulnerability scanners with credentials (mostly reads). The rule does not tell them apart; it is a policy rule: every alert is a real remote write to review.

**Evasions.** SMB3 encryption hides the pipe; WMI StdRegProv (DCOM, another interface) or PowerShell remoting set registry values without MS-RRP; BaseRegSetKeySecurity (21), RestoreKey (19) or LoadKey (13) change the registry without these opnums (not covered).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1112/ — remote registry modification with reg, requires the Remote Registry service and admin shares.
- Attack: https://raw.githubusercontent.com/fortra/impacket/impacket_0_12_0/impacket/dcerpc/v5/rrp.py — MS-RRP uuid and opnums (lines 37, 250, 270, 283, 495).
- Detection: https://attack.mitre.org/techniques/T1112/ — DET0280 AN0781: registry modifications via CLI/API on persistence and defence-evasion keys.

**References.**
- ATT&CK: T1112 https://attack.mitre.org/techniques/T1112/ — Modify Registry
- CVE: none found — searched: attack.mitre.org T1112 page, impacket rrp.py (feature abuse)

### Rule 1094430 — T1207 Rogue Domain Controller / DCShadow (DCERPC)
**Attack.** mimikatz `lsadump::dcshadow` registers a fake DC: it adds a `server` object under Sites by LDAP, creates the nTDSDSA object with IDL_DRSAddEntry over DRSUAPI, then calls IDL_DRSReplicaAdd on the real DC so that it pulls the attacker's changes from the rogue DC, and removes the registration.

**Signal.** DCE-RPC over TCP (endpoint-mapper port), client to server: a request PDU (version 5.0, type 0, little-endian drep) with opnum 5 (DRSReplicaAdd) or 17 (DRSAddEntry) on a connection that bound or altered context to DRSUAPI e3514235-4b06-11d1-ab04-00c04fc2dcd2. Distinctive because only domain controllers (and DC promotion) add replica links or nTDSDSA objects; the opnum is in the clear even when the stub is sealed.

**Rule logic.** Suricata 7.0.17's dcerpc parser never logs the request after NTLM AUTH3 here (`probe`: dcerpc 0), so WORKAROUND per the skill's raw-header fallback: noalert helper 1094431 (`|05 00|` depth 2, pcre for PTYPE 0x0b/0x0e, the UUID in wire order) sets `srg.b3r.g1.drsuapi`; 1094430 (`flowbits:isset`, `|05 00 00|` depth 3, drep `|10 00 00 00|` at offset 4, pcre opnum 5 or 0x11 at offset 22). 1 alert on dcshadow (DsReplicaAdd f56); 0 on the batch-2 DCSync traces (DRSUAPI opnum 3) and every negative. The opnum-17 branch is UNTESTED (no DRSAddEntry in the lab trace).

**Look-alikes.** DC-to-DC operations: `repadmin /add`, DC promotion (DRSAddEntry of the new nTDSDSA), KCC-triggered replica adds. Deploy with a source not-in-DC-list condition; without it every such admin action alerts (policy rule).

**Evasions.** Big-endian drep or a request that does not start a TCP segment; DCE-RPC over SMB named pipe \pipe\lsass (not covered: `alert tcp` raw on the TCP endpoint only); another interface's opnum 5/17 on the same connection after a DRSUAPI bind also fires (false positive, not evasion).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1207/ — DCShadow registers server and nTDSDSA objects and replicates changes.
- Attack: https://raw.githubusercontent.com/gentilkiwi/mimikatz/893aecdeceb448646dab68439e9e58238c777f6b/mimikatz/modules/lsadump/kuhl_m_lsadump_dc.c — LDAP add of the server object (line 2638), nTDSDSA via DRSAddEntry (line 2507), IDL_DRSReplicaAdd (line 2693).
- Detection: https://attack.mitre.org/techniques/T1207/ — DET0276 AN0770: DrsAddEntry and DrsReplicaAdd from non-DC hosts.

**References.**
- ATT&CK: T1207 https://attack.mitre.org/techniques/T1207/ — Rogue Domain Controller
- CVE: none found — searched: attack.mitre.org T1207 page, mimikatz source (design abuse, no CVE)

### Rule 1094440 — T1615 Group Policy Discovery (TCP / LDAP)
**Attack.** The adversary enumerates every GPO of the domain (PowerView Get-DomainGPO, Get-GPO -All) with an LDAP subtree search under CN=Policies,CN=System whose filter selects objectCategory or objectClass = groupPolicyContainer, then reads gPCFileSysPath and the GPO files in SYSVOL to find privilege-escalation paths.

**Signal.** LDAP over TCP 389/3268, client to server: a search filter equality item (BER context tag [3] 0xa3) whose attribute is objectClass or objectCategory and whose value is the 20-byte string `groupPolicyContainer`. Distinctive because the Windows Group Policy client asks for its GPOs by distinguishedName (MS-GPOL GPO Search message), not by class; enumerating all GPOs by class is an admin or recon action.

**Rule logic.** `alert tcp any any -> any [389,3268]` (Suricata 7 has no LDAP parser), `flow:established,to_server`, `content:"groupPolicyContainer"; nocase; fast_pattern`, pcre `\xa3[\x00-\x7f]\x04(\x0bobjectClass|\x0eobjectCategory)\x04\x14groupPolicyContainer` /i. Responses (to_client) and add requests (no 0xa3 item) cannot match. 1 alert on gpo-discovery; 0 on benign (normal LDAP user lookup) and every negative.

**Look-alikes.** GPMC, RSAT Get-GPO -All and AD audit tools issue the same search; the rule does not tell them apart (heuristic). The ordinary GP client does not.

**Evasions.** Windows' default LDAP sign-and-seal (Kerberos/NTLM SASL) or LDAPS encrypts the filter (missed: on a Windows domain the real Get-DomainGPO traffic is usually sealed); filters by DN or substring (`(objectClass=groupPolicy*)`), objectCategory given as the full schema DN, reading the GPOs straight from SYSVOL without LDAP; LDAP on a non-standard port.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1615/ — gpresult, Get-DomainGPO, SYSVOL Policies path.
- Attack: https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/d943001a7defb5e0d1657085a77a0e78609be58f/Recon/PowerView.ps1 — Get-DomainGPO filter (objectCategory=groupPolicyContainer), lines 13060 and 13113.
- Detection: https://attack.mitre.org/techniques/T1615/ — DET0055 AN0152: abnormal LDAP queries targeting groupPolicyContainer objects.

**References.**
- ATT&CK: T1615 https://attack.mitre.org/techniques/T1615/ — Group Policy Discovery
- CVE: none found — searched: attack.mitre.org T1615 page, PowerView source (no vulnerability)

## Checks
| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Image | `suricata.sh info` | INFO image jasonish/suricata:7.0.17@sha256:6f915ca6… 0b51818c4e0a 7.0.17 | — |
| Feasibility | `suricata.sh probe`, `keywords` | smb tx on winreg-modify/smb-collection; http 5 tx on caldera-beacon; dcerpc 0 on dcshadow (WORKAROUND raw header); no LDAP parser (raw tcp) | SUPPORTED (1094401, 1094410/11, 1094420/21, 1094440), WORKAROUND (1094430) |
| Provenance | `test_rule.sh` | 42 traces, lab capture, sha256 and cyberlab verify ok | PASS |
| Lint | `test_rule.sh` | each file loads all its rules, 0 failed | PASS (iter 1; one pre-test lint fix: UA bsize 111 -> 115) |
| Runtime | `test_rule.sh` | exit 0 on every trace | PASS |
| Detection | G1 attack traces | see per-technique table | PASS |
| False positives | 40 gated negatives per rule (39 + `smb` as --extra for 1094401 and 1094420/21) | 0 alerts | PASS |
| Profiles | `test_rule.sh --profiles rule-test` (existing profiles) | checksum-bad and pcapng verdicts = original; default checksum mode 0 alerts on all attack traces | PASS (NOTE: evaluation needs `-k none`) |
| Regression / tests/ registration | — | not run: no git in this run, orchestrator commits | UNTESTED |
| Existing-rule search | ET Open for Suricata 7.0.3 (`emerging.rules.tar.gz`, fetched 2026-12-06) grep for the two UUIDs, `groupPolicyContainer`, `Chrome/60.0.3112.113`, `/beacon`, sandcat, caldera, DCShadow | 1 comparable (sid 2043217), related not compared: 2029619/2029621/2029642/2029643 (other "SandCat" malware), 2060372 (Caldera CVE-2025-27364), 2028111 (deleted JA3) | — |
| External traces | — | none | — |
| check_attack_signal.py | `check_attack_signal.py --report rulegen/suricata-G1.md --rule <5 files> --require-strength` | all items PASS, 0 WARN | RESULT PASS |

Iterations: 1/5 for every rule (all passed on the first test run). Final evidence: `evidence/<rule>/iter-3` (full gate) and `iter-3-profiles` on the shipped files (summary.txt rule sha256 = shipped file sha256), RESULT PASS for all five. Earlier: after comment-only edits to the headers (Constants wording, CAPEC part dropped because CAPEC was not looked up), the full gate was re-run as `evidence/<rule>/iter-2`: same counts, RESULT PASS for all five; the last edit (1094410 Constants wording) was re-linted (3 rules loaded).

## Uncertainty and limits
- T1087.002, T1207 and T1615 rest on reimplementation traces (no live Caldera, mimikatz or PowerShell); the rule constants come from the tools' sources, not from the lab, except where stated.
- 1094430's opnum-17 branch and 1094421's opnum-7/8 branches are UNTESTED (not in the traces).
- 1094401's 5-files/60-s threshold is a writer choice and equals the lab sweep's file count (5); a "net use" copy of 1–4 files is missed, and if Suricata's SMB file tracking misses a file (compounded or encrypted reads) the count falls below the threshold. The lab has no working one-file benign copy (smb-collection-benign's CREATE fails); benign.pcap's single file read is the one-file negative.
- Real Windows LDAP is usually signed and sealed: 1094440 sees only unsealed LDAP.
- Suricata's default checksum mode misses every G1 attack trace; replay with `-k none`.

## Deviations
- Docker label: the task's bare `SRG_DOCKER_LABEL=attack-us26-b3r-suricata-g1` is rejected by `srg_docker.sh` (key=value required); used `attack-us26-b3r-suricata-g1=1`. Two tshark containers (cyberlab/tools:local, `--rm --network none`) carried the same label.
- Repo sync, Step 7 (register_test.sh / regression.sh) and Step 9 skipped: no git commands allowed; rule files left for the orchestrator.
- Benign-noise traces taken from `attack-us26-b2/refresh/labs/benign-noise/out/` instead of `traces/benign-noise/` (the latter has no verify.json, so provenance would FAIL); same sha256.
- Several alerting rules per file (allowed by the improved skill, `--sid a,b`).
- No separate `$WORK/attack-signal.md` and no `check_attack_signal.py --explanation` run before testing: the seven parts were written straight into this report and checked with `--report --require-strength` (RESULT PASS). No per-step Step Completion Reports were printed (unattended batch run); `research.md`, `brief.md` and `questions.md` are in the DGX work dir.
- CAPEC not looked up (optional); the rule headers carry no CAPEC part.

## Decision
Files left uncommitted for the orchestrator: `examples/2026-12-06-attack-us26-batch3-rerun/rules-suricata/{1094401.T1039-Data_from_Network_Shared_Drive-SMB,1094410.T1087.002-Account_Discovery-HTTP,1094420.T1112-Modify_Registry-WINREG,1094430.T1207-Rogue_Domain_Controller-DCERPC,1094440.T1615-Group_Policy_Discovery-TCP}.rules` and this report.

Rule file sha256 (final): `1094401.T1039-Data_from_Network_Shared_Drive-SMB.rules` 7b7806043de8; `1094410.T1087.002-Account_Discovery-HTTP.rules` ac55bf9e81a0; `1094420.T1112-Modify_Registry-WINREG.rules` ed9abc52c9fc; `1094430.T1207-Rogue_Domain_Controller-DCERPC.rules` 0e2f3052444c; `1094440.T1615-Group_Policy_Discovery-TCP.rules` 21886035c0ff.
