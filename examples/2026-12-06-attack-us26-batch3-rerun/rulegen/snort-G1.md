# snort-G1 — US26 batch-3 re-run, group G1 (AD / SMB / DCERPC, Samba AD lab): PARTIAL

Five capture files, six alerting rules (sids 1093401, 1093405, 1093406, 1093410, 1093415, 1093420; helpers 1093411, 1093416 are `flowbits:noalert`). Every alerting rule fires on its G1 lab attack trace and gives 0 alerts on every benign trace it gates: 34 for the non-SMB rules, 33 plus `smb` as `--extra` (0) for 1093401 and 1093410 (12-scenario default set, G1 benign and cross-attack traces, batch-2 samba-ad / forced-auth / loic), and 0 on 6 further batch-2 negatives run separately (forced-auth `wan-*` ×5, loic `udp`). Overall PARTIAL rather than COMPLETE: no `tests/` registration or regression run (no git in a shared worktree, orchestrator commits); the two DCE/RPC rules are a WORKAROUND (DCE header bytes + flowbits) because Snort's `dce_iface`/`dce_opnum` did not fire on the attack requests; T1039 is a threshold whose engine counting had to be measured; and three of the five captures rest on reimplemented (not real-tool) lab traffic.

Rules dir: `examples/2026-12-06-attack-us26-batch3-rerun/rules/`. DGX work dir: `~/experiments/attack-us26-b3r/rulegen/snort-G1/` (evidence under `evidence/<sid>/iter-<n>/`, profile runs under `evidence/<sid>/profiles/`).

Dataset labelling: unknown — the US26 paper and labels were not opened (fairness rule) → rules are written per attack behaviour; the evaluator decides how alerts map to labels.

## Engine and status

- Engine: Snort 3.7.3.0, `INFO image snort-rule-generator/snort:3.7.3.0 7a0cabd7a93c 3.7.3.0` (via `$SRG/skills/snort-rule-generator/scripts/snort.sh`, DGX `dgx-spark-remote`, `. ~/experiments/attack-us26-b3r/bin/env.sh`).
- Skill: `skills/snort-rule-generator` v1.10.0 of the re-run branch, run unattended (design choices taken by the writer and recorded here).
- Checksum mode: `-k none` (test_rule.sh default). The lab traces fail Snort's default `-k all` checksum checks (every profile run prints `NOTE profile original default(-k all) ... the lab trace itself fails the checksum checks`), so the evaluation must run with `-k none`.
- Containers: labelled `attack-us26-b3r-snort-g1=1` (plus the wrappers' `security-rule-generator.skill=snort-rule-generator`), `SRG_MAX_CONTAINERS=3`. My own tshark runs (`cyberlab/tools:local`) carried the same label and ran one at a time.

| Capture | Rules | Strength | Attack alerts (lab) | Benign alerts (all gating traces, see above) | Gate |
|---|---|---|---|---|---|
| T1039-Data_from_Network_Shared_Drive-SMB | 1093401 | threshold | 1 on smb-collection.pcap | 0 (smb scenario as --extra: 0) | RESULT PASS |
| T1087.002-Account_Discovery-HTTP | 1093405, 1093406 | signature | 5 (1093405) + 1 (1093406) on caldera-beacon.pcap | 0 / 0 | RESULT PASS |
| T1112-Modify_Registry-WINREG | 1093410 (+ helper 1093411) | policy | 1 on winreg-modify.pcap | 0 (smb scenario as --extra: 0) | RESULT PASS |
| T1207-Rogue_Domain_Controller-DCERPC | 1093415 (+ helper 1093416) | policy | 1 on dcshadow.pcap | 0 | RESULT PASS |
| T1615-Group_Policy_Discovery-TCP | 1093420 | presence-only | 1 on gpo-discovery.pcap | 0 | RESULT PASS |

## Fairness statement

- **Given:** the five G1 metadata lines of the task (group, capture, tactic, technique, sub, origin, attack, protocol, tool) and the technique ids.
- **Looked at:** the skill (`SKILL.md`, `references/attack-signal.md`, `lab-traffic.md`, `final-report.md`, script `--help`); the shared G1 lab README (`examples/2026-12-06-attack-us26-batch3-rerun/lab/shared/G1/README.md`); the G1 lab traces and `G1-MANIFEST.tsv` on the DGX (tshark field dumps to read SMB2 CREATE fields, DCE/RPC opnums and HTTP fields); the benign-noise, look-alike and batch-2 lab traces (as negatives only); public sources fetched in this run (below).
- **Not touched:** `~/datasets/` on the DGX; any US26 or CSE-CIC-IDS2018 pcap or CSV; the paper and its per-technique results; earlier batch-3 rules, reports or results (`examples/2026-12-06-attack-us26-batch3/{rules,mmt-rules,rules-suricata,rulegen,evidence,report.md}`, `examples/2026-12-06-engine-limits-us26/`, the plugin generator's `docs/use-cases/us26-batch3/`); GitHub issues; other writers' work dirs or rule files. I wrote my five rule files into the shared `rules/` dir by exact name and never listed or read that folder. No accidental opening to report.
- Two GitHub code searches (`gh search code` in `mitre/stockpile` for "net user /domain" and in `mitre/sandcat` for "DecodeString") located public tool source; no issue or PR was opened.

## Lab method and provenance

No new traces were generated: the batch-3 G1 labs cover every capture. All traces are cyberlab outputs used in place from their lab `out/` directories (sidecar + `verify.json` checked by `test_rule.sh`, `PASS provenance ... lab capture`).

| Trace (DGX) | Origin per lab README | sha256 (12) | Frames | Role |
|---|---|---|---|---|
| `~/experiments/attack-us26-b3/labs/G1/samba-ad/out/smb-collection.pcap` | real (smbclient vs Samba 4.19.5) | 3372a2ead7fa | 137 | attack T1039 |
| `.../samba-ad/out/smb-collection-benign.pcap` | real | 6d782c54bc42 | 45 | benign |
| `.../samba-ad/out/winreg-modify.pcap` | real (impacket 0.12.0 reg add / rrp) | 1821380090b8 | 126 | attack T1112 |
| `.../samba-ad/out/winreg-query.pcap` | real (impacket reg query) | 026dbed614c7 | 192 | benign |
| `.../samba-ad/out/dcshadow.pcap` | reimplementation of mimikatz dcshadow wire markers | 4bcffcffa869 | 76 | attack T1207 |
| `.../samba-ad/out/gpo-discovery.pcap` | reimplementation (ldapsearch + smbclient) of Get-GPO behaviour | 2d59ee6b13ca | 82 | attack T1615 |
| `.../samba-ad/out/benign.pcap` | real normal domain activity | 166bd42243e2 | 159 | benign |
| `~/experiments/attack-us26-b3/labs/G1/caldera-http/out/caldera-beacon.pcap` | reimplementation of mitre/sandcat @1a68819 HTTP contract | 65e076601645 | 82 | attack T1087.002 |
| `.../caldera-http/out/http-browse.pcap` | real browsing | da6eae5cba9c | 57 | benign |
| `~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/{win-keepalive,tls-retry-reset,tls-retry-reset-nat,browser-cdn-burst,dns,rdp,smb,internet-scan}.pcap` | cyberlab benign-noise, lab capture | 147da406c508, b1d3d022d854, 9ca2a98ae898, 78de9bf19e02, 1d113e5ef945, c78cfbf63541, c92490b5f4f9, 9d7d5bc3b8e4 | 74, 36, 180, 190, 20, 30, 42, 45 | default benign set (8) |
| `~/experiments/attack-us26-b3r/traces/benign-lookalikes/{dns-cdn,rdp-tls,tls-nosni,http-exe-download}.pcap` | improved cyberlab look-alikes, lab capture | 2c8715dff03d, a049bfbd09f0, 1be8ccb3501b, 6ca344f31951 | 24, 70, 45, 30 | default benign set (4 look-alikes) |
| `~/experiments/attack-us26-b2/refresh/labs/samba-ad/out/{benign,dcsync,dcsync-nopriv,psexec,qwinsta,share-removal,trust-discovery}.pcap` | batch-2 real Samba AD | f381a0104c06, 87298b341850, ebf970e05ab6, 7e3361542465, 5e80d2ec63a0, bc36bf0e3be9, 67ce1a7ff2f3 | 159, 125, 46, 167, 40, 95, 87 | negatives |
| `~/experiments/attack-us26-b2/refresh/labs/forced-auth/out/{benign,fixed-challenge,random-challenge,fixed-challenge-smb1}.pcap` | batch-2 real | b18c55305595, 7b449a15a8b4, 175d437d7203, c43aaf9aee21 | 58, 44, 43, 33 | negatives |
| `~/experiments/attack-us26-b2/refresh/labs/loic/out/{benign,http,tcp}.pcap` | batch-2 real | 23229ba10642, bece6d2fc212, 431446e7fa7f | 50, 1200, 960 | negatives |

The batch-2 copies under `~/experiments/attack-us26-b2/refresh/traces/` carry no `verify.json` and no `cyberlab_verify` in their sidecars, so the lab `out/` copies (same scenario names, with `verify.json`) were used instead. The 12-scenario default set is the 8 benign-noise scenarios plus the 4 look-alikes. HOME_NET is not used by any rule (`any` on both sides), so the "HOME_NET 198.51.100.160/28" convention does not arise.

**Benign scenarios, decided before the first test run.** No rule carries a `class` tag (none is a DNS/TLS heuristic or a file-download policy), so all 4 look-alikes gate as `--benign`. Of the default set, `smb` ("never attached to rules on SMB") is excluded for the two SMB-carried rules, 1093401 (T1039) and 1093410 (T1112, WINREG over the \winreg pipe), and passed as `--extra` (0 alerts both); it gates 1093405/6, 1093415 and 1093420. Every other scenario gates every rule. Every other G1 trace (attack traces of the other captures included) gates each rule as `--benign`.

**Capture profiles** (`test_rule.sh --profiles rule-test`, existing `out/profiles/` records, run with each capture's attack trace and its same-lab benign traces): every `checksum-bad` and `pcapng` copy gives the original's verdict, `RESULT PASS` for all five files. Each attack trace gets 0 alerts in Snort's default `-k all` mode because the lab traces fail checksum checks: `-k none` is required.

## Per-technique results

| Capture | Rule | Strength | Attack trace: alerts | Same-lab benign: alerts | Default set (12): alerts | Cross-negatives (G1 other attacks, b2 traces): alerts |
|---|---|---|---|---|---|---|
| T1039 | 1093401 | threshold | smb-collection 1 | smb-collection-benign 0, benign 0 | 0 on 11 gating; smb (--extra) 0 | 0 on all |
| T1087.002 | 1093405 | signature | caldera-beacon 5 | http-browse 0, benign 0 | 0 on 12 | 0 on all |
| T1087.002 | 1093406 | signature | caldera-beacon 1 | http-browse 0, benign 0 | 0 on 12 | 0 on all |
| T1112 | 1093410 | policy | winreg-modify 1 | winreg-query 0, benign 0 | 0 on 11 gating; smb (--extra) 0 | 0 on all |
| T1207 | 1093415 | policy | dcshadow 1 | benign 0 | 0 on 12 | 0 on all (incl. b2 dcsync, dcsync-nopriv) |
| T1615 | 1093420 | presence-only | gpo-discovery 1 | benign 0 | 0 on 12 | 0 on all |

Default-set detail (each gating trace 0 for each rule): win-keepalive, tls-retry-reset, tls-retry-reset-nat, browser-cdn-burst, dns, rdp, smb (gating for 1093405/6, 1093415, 1093420; --extra 0 for 1093401, 1093410), internet-scan, dns-cdn, rdp-tls, tls-nosni, http-exe-download. Commands: `run.sh <rule> <sids> <attack> -- [smb]` in the DGX work dir, a wrapper that calls `test_rule.sh --rule ... --sid ... --attack ... --benign ...(34) [--extra smb] --evidence evidence/<sid>/iter-<n>`; final iterations 1093401 iter-4 (iter-3 with the same rule body; iter-4 after a comment-only fix), 1093405 iter-1, 1093410 iter-3, 1093415 iter-2, 1093420 iter-1, all `RESULT PASS`.

## Rules by strength

| Rule | Strength | Class | Look-alike scenarios | Look-alike estimate |
|---|---|---|---|---|
| 1093405 | signature | — | — (no class; the 4 look-alikes gated as --benign: 0) | — |
| 1093406 | signature | — | — (no class; the 4 look-alikes gated as --benign: 0) | — |
| 1093401 | threshold | — | — (no class; the 4 look-alikes gated as --benign: 0) | Any client that opens more than 4 existing files for generic read on SMB shares within a minute: backup and sync agents, indexers, logon scripts, users opening a folder of documents, software deployment from a share. On a file server with active users this is many sources per hour; it is a collection indicator only in combination with the source (a server or admin host sweeping user shares) or volume. |
| 1093420 | presence-only | — | — (no class; the 4 look-alikes gated as --benign: 0) | Every GPMC/RSAT console, `Get-GPO -All`, `samba-tool gpo listall` and management or audit agents that enumerate GPOs send this search; on a Windows domain the clients' own policy processing mostly reads GPCs by DN, but admin and inventory tools make it a daily occurrence per admin host. Base rate in the 12 default scenarios: 0. Windows LDAP clients normally sign and seal (SASL GSS-SPNEGO), so on a real domain the filter is usually not visible at all. |
| 1093410 | policy | — | — | — |
| 1093415 | policy | — | — | — |

## How the attack works and how the rule detects it

### Rule 1093401 — T1039 Data from Network Shared Drive (SMB)

**Attack.** The adversary maps a share on a file server (net use, smbclient), walks it, and opens every file of interest for reading, copying the contents to the attacker host before exfiltration. In the lab, smbclient runs `recurse ON; mget *` against `//dc/data` and reads five decoy files in about 2 ms.

**Signal.** SMB2 over TCP 445, client to server: CREATE requests (opcode 0x0005) that open an existing file (disposition FILE_OPEN = 1), as a non-directory (create option 0x40), with the generic read access mask 0x00120089, counted per source. More than 4 such opens from one source within 60 s is a sweep; a user copying one document makes 1-2. Pipe opens (\winreg, \svcctl use mask 0x3), directory opens (option 0x1, mask 0x81/0x80) and writes (other masks and dispositions) do not match, which is why READ counting was rejected: the WINREG traces carry 11 and 28 pipe READs.

**Rule logic.** `alert tcp any any -> any 445`, `flow:to_server,established,only_stream`; `|FE|SMB` at offset 4 (after the NetBIOS header), opcode `|05 00|` 8 bytes after it, CREATE StructureSize `|39 00|` at the body start (header + 64), DesiredAccess `|89 00 12 00|` 22 bytes later, CreateDisposition `|01 00 00 00|` 8 bytes later, then `byte_test:1,&,0x40,0,relative` on CreateOptions; `detection_filter:track by_src,count 8,seconds 60`. Snort 3.7.3.0 counts each matching open twice in `detection_filter` (measured on the lab trace with debug copies: `count 1` alerted from the 1st open, `count 4` from the 3rd, `count 8` on the 5th), so `count 8` implements "more than 4 opens". The lab trace gives 1 alert, on the 5th open (reports\q4-notes.txt). The doubling holds on other flows: the `count 1` debug copy alerts once on b3 `benign.pcap` (one matching open, hello.txt) and once on `gpo-discovery.pcap` (one, GPT.INI); a `service:netbios-ssn` copy with `count 4` gives 4 alerts and a copy without `only_stream` 3, so both still double (debug rules and outputs: `evidence/t1039-debug/`). Where an engine build counts each open once, `count 8` means 9 opens.

**Look-alikes.** Backup, sync and indexing agents, logon scripts, Explorer opening many files, software installs from a share: all open many files for read and are not told apart. The benign traces (one-file copy, sysvol read of GPT.INI, normal domain activity, PsExec, the 12 default scenarios) stay at 0.

**Evasions.** Slowing the sweep below 5 files per minute; a client that asks for another access mask (e.g. FILE_READ_DATA only, or MAXIMUM_ALLOWED); SMB2 compound requests or several PDUs in one segment (only a PDU at the start of the reassembled segment is anchored); SMB 3 encryption (the transform header hides the CREATE); SMB1. All are missed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1039/ — ATT&CK technique: collecting files from network shares.
- Detection: https://attack.mitre.org/techniques/T1039/ — DET0410 / AN1146: unusual access or copying of files from mounted CIFS/SMB drives followed by large transfer.

**References.**
- ATT&CK: T1039 https://attack.mitre.org/techniques/T1039/ — Data from Network Shared Drive
- CAPEC: none found — searched: attack.mitre.org T1039 page (no CAPEC mapping listed)
- CVE: none found — searched: attack.mitre.org T1039; the technique abuses normal SMB file access, no vulnerability

### Rules 1093405 and 1093406 — T1087.002 Account Discovery: Domain Account over Caldera HTTP C2

**Attack.** A Caldera Sandcat agent beacons to its C2 with HTTP POST /beacon carrying base64(JSON) of its profile; the C2 replies with base64(JSON) instructions whose `command` field is itself base64. Here the tasked ability is stockpile's "Domain Account Discovery" (`net user /domain`, T1087.002); the agent decodes and runs it and posts the results back.

**Signal.** HTTP, client to server: POST with URI exactly `/beacon` and a request body starting `eyJ` (base64 of `{"`): Sandcat's fixed API path and body encoding (1093405). Server to client on the same flow: the response body, base64-decoded, contains `bmV0IHVzZXIgL2RvbWFp` (base64 of `net user /domai`, the 20 characters shared by the encodings of "net user /domain" with or without a trailing newline): the domain-account-discovery tasking itself (1093406). Normal web traffic does not post base64 JSON to a bare /beacon, and base64-in-base64 tasking naming net user /domain is specific to the C2.

**Rule logic.** 1093405: `alert http`, `flow:to_server,established`, `http_method` "POST", `http_uri` "/beacon" depth 7 with `bufferlen:7`, `http_client_body` "eyJ" depth 3, `flowbits:set,us26_g1.sandcat_beacon`. 1093406: `flow:to_client,established`, `flowbits:isset,us26_g1.sandcat_beacon`, `file_data` "eyJ" depth 3, `base64_decode; base64_data; content:"bmV0IHVzZXIgL2RvbWFp"`. Lab: 5 beacons, 1 tasking (the first reply; the later replies carry no instruction).

**Look-alikes.** Any web API whose endpoint is literally /beacon and that receives base64 JSON (some analytics SDKs use /beacon paths, though usually with JSON or form bodies). Not seen in any benign trace (http-browse, http-exe-download, loic http, browser-cdn-burst: 0).

**Evasions.** Caldera's HTTP contact path and the agent's user agent are configurable on other contacts; HTTPS (Sandcat over TLS) hides everything; another C2 contact (TCP, UDP, DNS tunnelling, GIST, Slack) is not covered; a renamed ability command or obfuscated command defeats 1093406; account discovery done over LDAP or SAMR by the agent's child process is not on this channel at all. The rules detect the C2 channel and its tasking, not the net.exe queries themselves.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1087/002/ — ATT&CK sub-technique: listing domain accounts with net user /domain.
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/contact/api.go — Sandcat HTTP contact: API_BEACON "/beacon" (line 20), base64 body (line 203).
- Detection: https://attack.mitre.org/techniques/T1087/002/ — DET0129 / AN0363: domain account enumeration using net.exe from non-admin endpoints.

**References.**
- ATT&CK: T1087.002 https://attack.mitre.org/techniques/T1087/002/ — Account Discovery: Domain Account
- CAPEC: none found — searched: attack.mitre.org T1087.002 page
- CVE: none found — searched: attack.mitre.org T1087.002, mitre/sandcat source; no vulnerability involved

### Rule 1093410 — T1112 Modify Registry (remote, WINREG)

**Attack.** An adversary with admin credentials opens the \winreg named pipe on a remote host over SMB, binds the MS-RRP (winreg) interface, opens a hive, creates a key and sets a value (reg.exe add \\host, impacket reg add), for persistence (Run keys, services), defense evasion or lateral movement.

**Signal.** DCE/RPC over SMB (TCP 139/445), client to server: a bind that names the winreg interface UUID 338cd001-2244-31f1-aaaa-900038001003, then a request PDU (little-endian) with opnum 22, BaseRegSetValue. Remote registry reads use other opnums (OpenKey 15, EnumKey 9, EnumValue 10, QueryValue 17; winreg.idl lines 238, 165, 184, 263) and the benign remote read (winreg-query) never sends 22; a remote value write changes another host's configuration.

**Rule logic.** Helper 1093411 (`flowbits:noalert`): `|05 00 0b|` bind followed by the little-endian UUID bytes sets `us26_g1.winreg_bound`. 1093410: `flow:to_server,established`, `flowbits:isset,us26_g1.winreg_bound`, request header `|05 00 00|`, drep `|10 00 00 00|` 1 byte later, opnum `|16 00|` 14 bytes after the drep (header offset 22). Snort's own `dce_iface`/`dce_opnum` were tried first: they never fired on the SetValue request (nor on any DRSUAPI request of the T1207 trace), and `dce_opnum` rejected a list ("6,22"), so the header is matched as bytes. CreateKey (opnum 6) was left out because svcctl's opnum 6 (QueryServiceStatus, https://raw.githubusercontent.com/samba-team/samba/samba-4.19.5/librpc/idl/svcctl.idl line 153) rides the same TCP flow in impacket's sessions (tshark: frame 55, svcctl opnum 6, TCP stream 2, which also binds winreg) and a flow-level flowbit cannot tell the pipes apart.

**Look-alikes.** Legitimate remote administration (reg.exe, GPMC remote edits, management agents, remote PowerShell's Set-ItemProperty via RRP) writes values the same way: it is policy, real activity whenever it fires. The flowbit is per TCP flow, so after a winreg bind any request with opnum 22 on any pipe of the same SMB connection matches, not only svcctl's (whose opnum 22 is SCSetServiceBitsA, an obsolete ANSI call, https://raw.githubusercontent.com/samba-team/samba/samba-4.19.5/librpc/idl/svcctl.idl line 420); no trace tests a second interface using opnum 22.

**Evasions.** Big-endian drep; SMB 3 encryption; a request split over several SMB2 WRITEs where the header is not at a segment start is still found (unanchored), but a header split across TCP segments without reassembly could be missed; doing the change via WMI (StdRegProv over DCOM), remote PowerShell (WinRM, TLS) or a scheduled task avoids MS-RRP entirely; CreateKey without SetValue and DeleteKey / DeleteValue (opnums 7, 8) are not covered (not in any trace, not shipped).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1112/ — ATT&CK technique: reg.exe used for local or remote registry modification.
- Attack: https://raw.githubusercontent.com/samba-team/samba/samba-4.19.5/librpc/idl/winreg.idl — winreg interface UUID (line 8) and winreg_SetValue as function 0x16 (line 322).
- Detection: https://attack.mitre.org/techniques/T1112/ — DET0280 / AN0781: abnormal registry modifications via CLI or direct API calls.

**References.**
- ATT&CK: T1112 https://attack.mitre.org/techniques/T1112/ — Modify Registry
- CAPEC: none found — searched: attack.mitre.org T1112 page
- CVE: none found — searched: attack.mitre.org T1112; remote registry writes with valid credentials exploit no vulnerability

### Rule 1093415 — T1207 Rogue Domain Controller (DCShadow, DCERPC)

**Attack.** mimikatz `lsadump::dcshadow` registers a fake DC: it adds a server object in the Configuration partition over LDAP, creates its nTDSDSA object with IDL_DRSAddEntry, then calls IDL_DRSReplicaAdd on a real DC so that the DC replicates the attacker's changes from the rogue DC, and removes the link again (IDL_DRSReplicaDel). The lab reimplements the LDAP registration and the DRSReplicaAdd request (Samba refuses both).

**Signal.** DCE/RPC over TCP (ncacn_ip_tcp, a dynamic port from the endpoint mapper), client to server: a bind to DRSUAPI e3514235-4b06-11d1-ab04-00c04fc2dcd2, then a request with opnum 5, DRSReplicaAdd. Replica-link creation is a replication-topology change made between DCs (KCC, repadmin /add, DC promotion), rare and never from a workstation; DCSync (DsGetNCChanges, opnum 3) and ordinary DRSUAPI use (DsBind, opnum 0) do not match.

**Rule logic.** Helper 1093416 (`flowbits:noalert`): bind `|05 00 0b|` at depth 3 followed by the little-endian UUID bytes sets `us26_g1.drsuapi_bound`. 1093415: `flow:to_server,established`, `flowbits:isset,us26_g1.drsuapi_bound`, request `|05 00 00|` at depth 3, drep `|10 00 00 00|` at offset 4, opnum `|05 00|` at offset 22. The request is sealed (auth level 6) but the header is clear. The LDAP add of an nTDSDSA object that the lab sends was not used: in mimikatz's source the nTDSDSA object is created by IDL_DRSAddEntry (line 2474) and the LDAP add carries objectClass "server" (line 2612), so the lab's LDAP marker disagrees with the tool, and the source wins.

**Look-alikes.** Real DCs adding replication partners (KCC, repadmin /add, new DC promotion) send the same request: allow-list DC addresses. Batch-2 DCSync traffic (dcsync, dcsync-nopriv) gives 0.

**Evasions.** Reusing an existing replication link without DRSReplicaAdd (only DRSReplicaSync or waiting for the normal schedule); several PDUs per segment (the request is anchored at the segment start); big-endian drep; DRSUAPI over SMB named pipe (\lsass) instead of TCP. The IDL_DRSAddEntry (opnum 17) step is not covered (not in the lab trace, not shipped).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1207/ — ATT&CK technique: registering a rogue DC (server and nTDSDSA objects) and replicating changes.
- Attack: https://raw.githubusercontent.com/gentilkiwi/mimikatz/893aecdeceb448646dab68439e9e58238c777f6b/mimikatz/modules/lsadump/kuhl_m_lsadump_dc.c — mimikatz dcshadow: IDL_DRSAddEntry (line 2474), LDAP server object (line 2612), IDL_DRSReplicaAdd (line 2693).
- Detection: https://attack.mitre.org/techniques/T1207/ — DET0276 / AN0770: replication RPC calls (DrsAddEntry, DrsReplicaAdd, GetNCChanges) originating from non-DC hosts.

**References.**
- ATT&CK: T1207 https://attack.mitre.org/techniques/T1207/ — Rogue Domain Controller
- CAPEC: none found — searched: attack.mitre.org T1207 page
- CVE: none found — searched: attack.mitre.org T1207; DCShadow abuses legitimate replication with admin rights, no vulnerability

### Rule 1093420 — T1615 Group Policy Discovery (TCP: LDAP)

**Attack.** The adversary enumerates Group Policy objects (PowerView Get-DomainGPO, Get-GPO -All, samba-tool gpo listall): an LDAP subtree search for every groupPolicyContainer object with its gPCFileSysPath, then reads GPT.INI and policy files from SYSVOL to learn security settings and privilege-escalation paths.

**Signal.** LDAP over TCP 389/3268, client to server: a searchRequest (BER [APPLICATION 3], 0x63) whose equality filter value is the 20-byte string "groupPolicyContainer" (objectClass or objectCategory). The protocol column says TCP; I assumed it means this LDAP search (and the SMB SYSVOL read), and wrote the rule on LDAP. The SYSVOL GPT.INI read was not used: every domain member reads it at each policy refresh.

**Rule logic.** `alert tcp any any -> any [389,3268]`, `flow:to_server,established`, `content:"|04 14|groupPolicyContainer",nocase`, and a pcre anchored at the LDAPMessage start that requires SEQUENCE, a messageID INTEGER and the 0x63 searchRequest tag (so add/modify requests that create GPOs do not match).

**Look-alikes.** GPMC, RSAT and admin or inventory tools enumerate GPOs the same way: this is a presence-only signal. Windows clients' own policy processing usually reads GPCs by DN, which may contain the string only as a DN (CN=Policies), not as this filter value. Benign domain traffic, sysvol reads and the 12 default scenarios give 0.

**Evasions.** LDAP signing and sealing (the Windows default for ADSI/PowerShell) or LDAPS hides the filter; a substring filter (groupPolicy*), a filter on a different attribute (e.g. gPCFileSysPath=*) or a base search per GPO DN avoid the exact value; ADWS (Get-GPO via the AD web service on 9389) or gpresult on the host (RSoP, no LDAP search of all GPOs) avoid it too.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1615/ — ATT&CK technique: gpresult and Get-DomainGPO used to gather GPO settings.
- Attack: https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/d943001a7defb5e0d1657085a77a0e78609be58f/Recon/PowerView.ps1 — Get-DomainGPO filter (objectCategory=groupPolicyContainer), line 13060.
- Detection: https://attack.mitre.org/techniques/T1615/ — DET0055 / AN0152: abnormal LDAP queries targeting groupPolicyContainer objects.

**References.**
- ATT&CK: T1615 https://attack.mitre.org/techniques/T1615/ — Group Policy Discovery
- CAPEC: none found — searched: attack.mitre.org T1615 page
- CVE: none found — searched: attack.mitre.org T1615; GPO enumeration is a normal authenticated read

## No-rule captures

None: each of the five captures has a rule. Two signals were considered and dropped: the LDAP nTDSDSA add for T1207 (the source contradicts the lab, see above) and the SYSVOL GPT.INI read for T1615 (normal policy processing).

## Sources fetched in this run

- ATT&CK pages via `fetch_intel.py`: https://attack.mitre.org/techniques/T1039/, https://attack.mitre.org/techniques/T1087/002/, https://attack.mitre.org/techniques/T1112/, https://attack.mitre.org/techniques/T1207/, https://attack.mitre.org/techniques/T1615/.
- https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/contact/api.go, https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/sandcat.go, https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/execute/execute.go.
- https://raw.githubusercontent.com/mitre/stockpile/996ec41cd1c5d1c7cc09e620fc55dabe5aefd9cc/data/abilities/discovery/c7ec57cd-933e-42b6-99a4-e852a9e57a33.yml
- Samba 4.19.5 (the lab's DC version): https://raw.githubusercontent.com/samba-team/samba/samba-4.19.5/librpc/idl/winreg.idl, https://raw.githubusercontent.com/samba-team/samba/samba-4.19.5/librpc/idl/drsuapi.idl, https://raw.githubusercontent.com/samba-team/samba/samba-4.19.5/librpc/idl/security.idl, https://raw.githubusercontent.com/samba-team/samba/samba-4.19.5/libcli/smb/smb_constants.h, https://raw.githubusercontent.com/samba-team/samba/samba-4.19.5/libcli/smb/smb2_constants.h, https://raw.githubusercontent.com/samba-team/samba/samba-4.19.5/libcli/smb/smb2cli_create.c, https://raw.githubusercontent.com/samba-team/samba/samba-4.19.5/python/samba/netcmd/gpo.py.
- https://raw.githubusercontent.com/fortra/impacket/impacket_0_12_0/impacket/dcerpc/v5/rrp.py
- https://raw.githubusercontent.com/gentilkiwi/mimikatz/893aecdeceb448646dab68439e9e58238c777f6b/mimikatz/modules/lsadump/kuhl_m_lsadump_dc.c
- https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/d943001a7defb5e0d1657085a77a0e78609be58f/Recon/PowerView.ps1
- https://www.rfc-editor.org/rfc/rfc4511.txt; https://pubs.opengroup.org/onlinepubs/9629399/chap12.htm (DCE 1.1 RPC, connection-oriented PDUs, section 12.6.4).

## Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Image | `snort.sh info` | `INFO image snort-rule-generator/snort:3.7.3.0 7a0cabd7a93c 3.7.3.0` | — |
| Feasibility | `snort.sh probe` dce_smb / dce_tcp / http_inspect; `module dce_opnum`, `base64_decode` | dce_smb requests=8 on winreg-modify; dce_tcp requests=3 on dcshadow; http_inspect post_requests=5 on caldera-beacon. dce_iface/dce_opnum never fired on the SetValue or DRSUAPI requests | SUPPORTED (HTTP, raw TCP); WORKAROUND for DCE (byte match + flowbits) |
| Provenance | `test_rule.sh` | every --attack/--benign: lab capture, sha256 + cyberlab verify ok | PASS |
| Lint | `test_rule.sh` | text rules = baseline 219 + N, 0 errors | PASS |
| Detection | G1 lab attack traces | 1 / 5+1 / 1 / 1 / 1 alerts | PASS |
| False positives | 34 gating benign traces per rule | 0 | PASS |
| Profiles | `test_rule.sh --profiles rule-test` | checksum-bad and pcapng same verdict; `-k none` required | PASS (NOTE: -k none) |
| Regression / `tests/` registration | not run | no git, shared worktree; orchestrator commits | UNTESTED |
| Existing-rule search | not done (time budget) | — | — |
| check_attack_signal | `check_attack_signal.py --report rulegen/snort-G1.md --rule <5 files> --require-strength` | all items PASS, 0 WARN | RESULT PASS |

## Deviations

- `SRG_DOCKER_LABEL=attack-us26-b3r-snort-g1` was rejected by the wrappers ("--label takes key=value"); the label used is `attack-us26-b3r-snort-g1=1`.
- No `$WORK/attack-signal.md` per rule and no `check_attack_signal.py --explanation` run before testing; the seven parts were written straight into this report and checked with `--report ... --require-strength` at the end.
- Repo sync, `register_test.sh` and `regression.sh` skipped (no git commands allowed; shared worktree).
- Batch-2 traces taken from `~/experiments/attack-us26-b2/refresh/labs/*/out/` instead of `refresh/traces/` (the latter have no verify.json).
- Snort's `dce_iface`/`dce_opnum` did not fire on the lab's WINREG SetValue request (frame 118) nor on either DRSUAPI request of `dcshadow.pcap` (frames 56, 71), while the same options fired on the other winreg and svcctl requests, sealed ones included (frames 106, 112, auth level 6). The three missed requests are each the last DCE request on their TCP flow; the root cause is not established. Debug rules, alert files and the tshark request list (opnum, auth level per frame): `evidence/dce-debug/`. A `dce_opnum` list ("6,22") was also rejected by the parser. The rules match the DCE header bytes instead.
- T1039's `detection_filter` count was set to 8 after measuring Snort's double counting on the attack trace (see the rule logic). The intended threshold (more than 4 read-opens per minute) was chosen before testing.
- The T1087.002 rules key on the Caldera C2 channel the capture's tool column names; the account discovery itself (net.exe → SAMR/LDAP on the victim) is not what is on the HTTP wire.
- Profiles ran with each capture's attack trace and same-lab benign traces only (not the full benign set). The 1093401 profile evidence (`evidence/1093401/profiles/`) was made before a comment-only edit of the rule file, so its rule sha256 differs from the final file; the rule body is the same.
- Scratch debug files used sids outside my range (1093000–1093035 and 1093100) in one opnum sweep; they never reached `rules/` and were deleted. The kept debug files use 1093440–1093449.
- An earlier debug directory was removed with `rm -rf dbg-*` in my own work dir; the DCE and T1039 debug runs were redone and kept under `evidence/`.
- Extra batch-2 negatives (forced-auth `wan-benign`, `wan-fixed-challenge`, `wan-fixed-challenge-smb1`, `wan-random-challenge`, `wan-stock-challenge`, loic `udp`) were run in a second `test_rule.sh` per file (`evidence/<sid>/extra-negatives/`): 0 alerts for every rule, `RESULT PASS`.
