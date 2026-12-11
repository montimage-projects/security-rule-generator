# mmt-G1 — US26 batch 3 re-run, group G1 (Active Directory / SMB / DCERPC), MMT-Security

Result: PARTIAL — 7 rules (mmt-rules/600–606) for 5 captures; every gated run RESULT PASS. PARTIAL because rule 600 rests on a DPI workaround (hand parse of SMB2 from tcp.p_payload; mmt-dpi extracts no smb.* attribute), three captures are reimplementations rather than the real Windows tool, valgrind is not available through the shim, and Step 7 (check/ registration, regression.sh) was not run in this benchmark mode.

- Writer: mmt-G1 (blind rule writer, unattended), issue #91 batch-3 re-run, 2026-12-06.
- Skill: `skills/mmt-rule-generator` v1.18.0 of this re-run branch (Strength:/Constants: headers, look-alike scenarios, multi-sid test_rule.sh, container labels and cap).
- Engine: MMT-Security tools (`compile_rule`, `rule_info`, `mmt_sec_standalone`) from image `us26-improve/mmt-plugins:dev` through the DGX shim (`mmt-test-rule` = `$SRG/skills/mmt-rule-generator/scripts/test_rule.sh`, `MMT_SEC_REPO` = the shim dir); MMT-DPI 1.10.3 (6a0afb46) (`strings libmmt_core.so` in the image) with the example plugins DCERPC_EXAMPLE (id 997) and LDAP_EXAMPLE (id 998) loaded. mmt-security version string: not exposed by the image.
- Host: DGX (`ssh dgx-spark-remote`), work dir `~/experiments/attack-us26-b3r/rulegen/mmt-G1/` (logs `test-<id>.log`, `extra-<id>.log`, `prof-<id>.log`, candidate files `600.cand_b.xml`, `600.cand_c.xml`, driver `run_g1.sh`). Containers labelled `attack-us26-b3r-mmt-g1=1` (plus `security-rule-generator.skill=mmt-rule-generator`), `SRG_MAX_CONTAINERS=3`.

## Fairness statement

- **Given:** the five G1 capture metadata lines (technique ids, tactic, attack text, protocol column, tool) and the task brief.
- **Looked at:** this branch's skill and references; the G1 lab README (`examples/2026-12-06-attack-us26-batch3-rerun/lab/shared/G1/README.md`); the G1 lab traces on the DGX (`~/experiments/attack-us26-b3/traces/{samba-ad,caldera-http}/`, `G1-MANIFEST.tsv`, per-lab `out/` copies) with tshark in `cyberlab/tools:local`; the default benign set (8 benign-noise + 4 look-alike scenarios); batch-2 real traces (samba-ad, forced-auth, loic) and the other groups' batch-3 lab traces (G3, G4, http-delivery, smtp-delivery) as extra negatives — after rule 601 stayed silent on `g3-http-c2/caldera.pcap` I read that trace with tshark: its HTTP request lines and the raw tcp.payload of two of its frames (a base64 body and a /file/download request); rule 606 was written after that (see Deviations); the plugin models `dcerpc/plugin.yaml` and `ldap/plugin.yaml` (their header comments name earlier batch-3 rule ids 382–384 as motivation; I did not open those rules); batch-2 MMT rules 332, 356 and 360 (`examples/2026-12-05-attack-us26-batch2/mmt-rules/`) as syntax patterns; public sources listed per rule, all fetched in this run.
- **Not touched:** anything under `~/datasets/`; any US26 or CSE-CIC-IDS2018 pcap or CSV; the paper's per-technique results; every earlier batch-3 rule, report or result (`examples/2026-12-06-attack-us26-batch3/{rules,mmt-rules,rules-suricata,rulegen,evidence,report.md}`, `examples/2026-12-06-engine-limits-us26/`, the plugin generator's `docs/use-cases/us26-batch3/`); GitHub issues; other writers' work dirs or rule files of this re-run (I saw the directory names `snort-G1`, `suricata-G1` in `rulegen/` listing only). No git command was run.

## Lab method and provenance

No new lab capture was generated: the batch-3 G1 labs already cover each capture (real Samba 4.19.5 AD DC vs impacket 0.12.0 / smbclient; a Sandcat HTTP-contract reimplementation). Two **crafted** traces were added for rule 605 in `lab/mmt/G1/` (stdlib generator `gen_605_ldap.py`, SHA256SUMS): `gpo-powerview-style.pcap` (sha256 fcd9c9fc11a9, 9 frames) and `gpo-base-read.pcap` (d0a2ff1cd072, 9 frames), tshark-checked (searchRequest wholeSubtree at DC=lab,DC=test; baseObject at the GPO DN).

| Trace (DGX `~/experiments/attack-us26-b3/traces/`) | Provenance | sha256 (12) | Frames | Role |
|---|---|---|---|---|
| samba-ad/smb-collection.pcap | lab capture, real smbclient (recurse, mget) | 3372a2ead7fa | 137 | attack T1039 |
| samba-ad/smb-collection-benign.pcap | lab capture, real smbclient single get | 6d782c54bc42 | 45 | benign |
| samba-ad/winreg-modify.pcap | lab capture, real impacket reg add + rrp | 1821380090b8 | 126 | attack T1112 |
| samba-ad/winreg-query.pcap | lab capture, real impacket reg query | 026dbed614c7 | 192 | benign |
| samba-ad/dcshadow.pcap | reimplementation of mimikatz lsadump::dcshadow wire calls (LDAP adds + DRSUAPI DRSReplicaAdd) | 4bcffcffa869 | 76 | attack T1207 |
| samba-ad/gpo-discovery.pcap | reimplementation of Get-GPO with real LDAP search + SMB SYSVOL read | 2d59ee6b13ca | 82 | attack T1615 |
| samba-ad/benign.pcap | lab capture, normal domain activity | 166bd42243e2 | 159 | benign |
| caldera-http/caldera-beacon.pcap | reimplementation of mitre/sandcat HTTP contract @1a688193 | 65e076601645 | 82 | attack T1087.002 |
| caldera-http/http-browse.pcap | lab capture, real HTTP browsing | da6eae5cba9c | 57 | benign |

Default benign set (all `lab capture`): benign-noise `~/experiments/attack-us26-b2/refresh/traces/benign-noise/` browser-cdn-burst 78de9bf19e02, dns 1d113e5ef945, internet-scan 9d7d5bc3b8e4, rdp c78cfbf63541, smb c92490b5f4f9, tls-retry-reset-nat 9ca2a98ae898, tls-retry-reset b1d3d022d854, win-keepalive 147da406c508; look-alikes `~/experiments/attack-us26-b3r/traces/benign-lookalikes/` dns-cdn 2c8715dff03d, rdp-tls a049bfbd09f0, tls-nosni 1be8ccb3501b, http-exe-download 6ca344f31951. No rule uses HOME_NET, so the HOME_NET 198.51.100.160/28 convention did not apply.

Extra negatives (gated in the main run): every other G1 trace not used as that rule's attack; batch-2 `samba-ad/{benign,dcsync-nopriv,dcsync,psexec,qwinsta,share-removal,trust-discovery}`, `forced-auth/{benign,fixed-challenge,fixed-challenge-smb1,random-challenge,wan-benign,wan-fixed-challenge,wan-fixed-challenge-smb1,wan-random-challenge,wan-stock-challenge}`, `loic/{benign,http,tcp,udp}`. Informational run: the 48 batch-3 traces of groups G3, G4, http-delivery and smtp-delivery.

**Benign scenarios (decided before the first run).** No G1 rule carries a class tag (none is a DNS/TLS heuristic or a file-download policy), so the four look-alike scenarios are ordinary gating `--benign` traces for every rule. All 8 benign-noise scenarios are attached to every rule except `smb` for rule 600 (an SMB rule: excluded by the *Default benign set* table, run separately as informational). Rules 602 and 603 ride DCE/RPC (602 over an SMB2 pipe) but are not SMB-session rules, so `smb` gates them.

## Per-technique results

| Capture | Rule(s) | Strength | Attack alerts | Own benign | 12 default scenarios (gated) | Extra negatives (27 gated: 7 other G1 traces + 20 batch-2) | Informational | Gate |
|---|---|---|---|---|---|---|---|---|
| T1039-Data_from_Network_Shared_Drive-SMB | 600 smb2_bulk_file_read | threshold | smb-collection 1 | smb-collection-benign 0 | 11 attached: 0 each; smb excluded | 0 | smb 0; G3/G4/delivery traces 0 | RESULT PASS (iteration 2) |
| T1087.002-Account_Discovery-HTTP | 601 caldera_sandcat_beacon | signature | caldera-beacon 5 | http-browse 0 | 12 attached: 0 each | 0 | G3/G4/delivery 0 (g3-http-c2/caldera.pcap 0: Go-http-client UA) | RESULT PASS |
| T1087.002-Account_Discovery-HTTP | 606 caldera_beacon_base64_body | heuristic | caldera-beacon 5 | http-browse 0 | 12 attached: 0 each | 0 | g3-http-c2/caldera.pcap 2 (a Caldera beacon trace: true detections); all other G3/G4/delivery 0 | RESULT PASS |
| T1112-Modify_Registry-WINREG | 602 winreg_remote_write | policy | winreg-modify 2 (consistent with CreateKey f112 and SetValue f118 in tshark) | winreg-query 0 | 12 attached: 0 each | 0 (incl. psexec, svcctl over SMB) | G3/G4/delivery 0 | RESULT PASS |
| T1207-Rogue_Domain_Controller-DCERPC | 603 drsuapi_replica_add | policy | dcshadow 1 (consistent with DsReplicaAdd f56) | benign 0 | 12 attached: 0 each | 0 (incl. batch-2 dcsync, opnum 3) | G3/G4/delivery 0 | RESULT PASS |
| T1207-Rogue_Domain_Controller-DCERPC | 604 ldap_add_site_server_object | policy | dcshadow 2 (consistent with the server-object add f27 and the NTDS Settings add f29, a lab artefact) | benign 0 | 12 attached: 0 each | 0 | G3/G4/delivery 0 | RESULT PASS |
| T1615-Group_Policy_Discovery-TCP | 605 ldap_gpo_container_enum | heuristic | gpo-discovery 1 (consistent with f27); crafted PowerView-style 1, crafted base-scope GPO read 0 | benign 0 | 12 attached: 0 each | 0 | G3/G4/delivery 0 | RESULT PASS |

Final confirmation run after the last header-comment edits (logic unchanged): each rule against its attack trace, its own benign trace and the gated default scenarios, `final-<id>.log`: attack counts as above, 0 benign alerts, RESULT PASS for all 7. After the 605 header edit (PowerView URL pinned, crafted traces added), `final-605b.log`: gpo-discovery 1, gpo-powerview-style 1, gpo-base-read 0, benign.pcap and the 12 scenarios 0, RESULT PASS. `check_attack_signal.py --report rulegen/mmt-G1.md --rule mmt-rules/600…606 --require-strength`: RESULT PASS.

Commands (on the DGX, in the work dir): `bash run_g1.sh <xml> <id> <attack> -- <benign...>` (wraps `mmt-test-rule --rule <xml> --id <id> --attack ... --benign ...`); informational: `mmt-test-rule --rule <xml> --id <id> --benign <trace>...`; profiles: `mmt-test-rule ... --attack ~/experiments/attack-us26-b3/labs/G1/<lab>/out/<attack>.pcap --benign .../out/<benign>.pcap --profiles rule-test`.

### Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| DPI declared | `dpi-lookup proto DCERPC_EXAMPLE / LDAP_EXAMPLE / http / smb` | all attributes used are declared | PASS |
| DPI extracted | `probe_attrs.sh` on the attack traces | DCERPC_EXAMPLE ptype/opnum/interface_uuid 14–23 pkts; LDAP_EXAMPLE operation/object_dn/base_dn/scope ≥1; http.method/uri/user_agent 5; **smb.\* 0** on smb-collection | PASS (smb: WORKAROUND) |
| Compile (-Werror) | `test_rule.sh` | 7 rules built, no warning | PASS |
| Runtime | `test_rule.sh` | exit 0 on every pcap | PASS |
| Detection | attack traces above | ≥1 alert each | PASS |
| False positives | 12 default scenarios (11 for 600) + own benign + 27 extra negatives (7 other G1 + 20 batch-2) | 0 alerts | PASS |
| Profiles | `--profiles rule-test` on the lab `out/` copies | checksum-bad and pcapng: same verdict as the original, every rule | PASS (NOTE: no checksum switch in MMT) |
| Valgrind | — | not available through the shim | UNTESTED |
| Regression / check/ registration | — | not run: no git and no mmt-security checkout in benchmark mode | — |
| Existing-rule search | batch-2 mmt-rules (360 DCSync DRSUAPI, 332, 356) | no existing MMT rule for SMB2 bulk read, winreg write, DRSReplicaAdd, LDAP server add, GPO enumeration, Sandcat beacon | — |

### Rule 600 candidates (Step 5.7)

| Candidate | Files / window | smb-collection | All gated benign | Note |
|---|---|---|---|---|
| A (kept, 600.smb2_bulk_file_read.xml) | 4 distinct FileIds / 10 s | 1 | 0 | middle of the three |
| B (600.cand_b.xml, work dir) | 3 / 5 s | 1 | 0 | closer to a two-file copy |
| C (600.cand_c.xml, work dir) | 5 / 30 s | 1 | 0 | equals the lab sweep size: no margin |

Iteration 1 of A (no pipe-tree exclusion) alerted on winreg-query.pcap (1) and batch-2 psexec.pcap (1): reads of DCE/RPC named pipes (winreg, svcctl) on IPC$ are SMB2 READs on distinct FileIds. Iteration 2 learns pipe trees from TREE_CONNECT responses with ShareType PIPE and skips READs on them; all three candidates were tested with that fix.

## Rules by strength

| Rule | Strength | Class | Look-alike scenarios | Look-alike estimate |
|---|---|---|---|---|
| 601 | signature | — | — | — |
| 606 | heuristic | — | — | Any web service with a POST "/beacon" endpoint whose body is base64-encoded JSON; analytics "/beacon" endpoints (navigator.sendBeacon) carry plain JSON or form data, so rare: estimated a handful of flows per month in a large network, none in the lab sets |
| 605 | heuristic | — | — | Every GPMC/RSAT console, `samba-tool gpo listall`, PowerShell Get-GPO run by admins, and management/inventory tools that list GPOs: a few to tens of searches per day per domain from admin hosts; Windows logon GP processing (base-scope reads of linked GPOs) is not expected to match but was not tested on a Windows client |
| 600 | threshold | — | — | Any legitimate copy of 4+ files from one server in 10 s: folder copies, roaming-profile and folder-redirection sync, software deployment from a share, logon GPO processing reading several SYSVOL files, backup agents: hundreds to thousands of windows per day on a file server; the rule is a hunting/correlation signal, not a stand-alone alert |
| 602 | policy | — | — | — |
| 603 | policy | — | — | — |
| 604 | policy | — | — | — |

## How the attack works and how the rule detects it

### Rule 600 — T1039 Data from Network Shared Drive

**Attack.** After mapping a share with net use (or smbclient), the adversary sweeps it: the client lists the directories and then opens, reads and closes each file of interest in turn (smbclient `recurse; mget *`, robocopy, copy *), pulling the data to the staging host before exfiltration.

**Signal.** SMB2 over TCP, client to server: SMB2 READ requests (ProtocolId FE 'SMB', Command 0x0008, SERVER_TO_REDIR clear, READ StructureSize 49) on a tree that is not a named-pipe share, naming at least 4 distinct FileIds from one client to one server within a 10 s window. It is distinctive because one interactive open reads a single FileId (the benign single get reads 1), while a sweep reads many different files back to back (the lab sweep read 5 in 2 ms). Named-pipe trees (IPC$, TREE_CONNECT response ShareType 0x02) are excluded because RPC over pipes reads many pipe handles.

**Rule logic.** One COMPUTE event calls `em_smb2_collect(tcp.p_payload, tcp.payload_len, ip.src, ip.dst, meta.utime)`; it walks the first SMB2 message of the segment and its compound chain, records pipe trees from TREE_CONNECT responses, and for each READ request on another tree adds the FileId to a per-(client, server) tumbling 10 s window (16 FileIds, 1024 slots), firing once when the 4th distinct FileId arrives. Event 2 adds the addresses. Thresholds overridable with `MMT_SEC_SMBCOLLECT_FILES` / `MMT_SEC_SMBCOLLECT_SECS`. This is a DPI WORKAROUND: mmt-dpi 1.10.3 extracted no smb.* attribute on these traces.

**Look-alikes.** Legitimate multi-file copies (folder copy, profile sync, software deployment, GP processing reading several SYSVOL files, backup) look the same and are not told apart; the pipe-tree exclusion removes RPC-over-SMB (winreg-query and psexec traces now 0). Benign single get, benign domain activity, the smb scenario (informational) and all other sets: 0.

**Evasions.** Copy fewer than 4 files per 10 s (slow collection), SMB3 encryption (transform header FD 'SMB': nothing readable), SMB1, READ requests that are not the first message of a segment and not in a compound chain (pipelined), a pipe-tree table collision, or a capture that starts after the TREE_CONNECT. File names are not checked, so "files of interest" is not judged.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1039/ — ATT&CK T1039, collecting files from network shares.
- Detection: https://attack.mitre.org/techniques/T1039/ — DET0410 AN1146, unusual copying of files from mounted CIFS/SMB drives.

**References.**
- ATT&CK: T1039 https://attack.mitre.org/techniques/T1039/ — Data from Network Shared Drive
- CAPEC: CAPEC-639 https://capec.mitre.org/data/definitions/639.html — Probe System Files (mapped to T1039 in the CAPEC STIX bundle)
- CVE: none found — searched: attack.mitre.org T1039, cve.org (no vulnerability involved)

### Rules 601 and 606 — T1087.002 Account Discovery: Domain Account (via Caldera)

**Attack.** In the capture's scenario, Caldera tasks a Sandcat agent with "net user /domain". The agent beacons to the C2 with HTTP POSTs to /beacon whose body is base64 of its JSON profile, receives the command (base64 inside base64 JSON), runs it, and returns the domain account list in the next beacon.

**Signal.** HTTP, agent to C2. Rule 601: a POST to "/beacon" carrying Sandcat's compiled-in default User-Agent (Chrome 60 on Windows 10); the fixed API path plus a 2017 browser string that the agent sets on every beacon (api.go line 209) is the Caldera HTTP contact, which no browser produces. Rule 606: a POST to "/beacon" followed on the same connection within 5 s by a body segment that starts with "eyJ" and is base64 text, i.e. base64 of a JSON object, independent of the User-Agent. Neither sees "net user /domain" itself: the command and its output are base64 inside base64 JSON, so the rules detect the C2 channel that carries the discovery.

**Rule logic.** 601: one COMPUTE event with `http.method == 'POST'`, `http.uri == '/beacon'` and an exact `http.user_agent` match, event 2 adds addresses; delay 0. 606: THEN chain, event 1 the POST /beacon request header, event 2 a later packet with the same source, destination and source port whose `tcp.p_payload` passes `em_b64json` (starts "eyJ", first 64 bytes base64), delay 0+ to 5 s.

**Look-alikes.** Analytics endpoints named /beacon (navigator.sendBeacon) receive POSTs, but with plain JSON or form bodies and browser user agents: neither rule fires on them in principle; no lab trace has one. http-browse, browser-cdn-burst, win-keepalive, http-exe-download and all other HTTP traces: 0.

**Evasions.** 601: the operator's httpUserAgent option (api.go line 92) or a different contact (TCP, UDP, DNS, HTTPS with TLS): another group's Caldera trace with a Go-http-client UA gave 601 0 alerts and 606 2. 606: HTTPS, a body in the same segment as the headers (the rule needs a later segment), a modified agent that drops the base64 wrapper. Both miss any C2 that does not use /beacon.

**Sources.**
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/contact/api.go — Sandcat HTTP contact: API_BEACON "/beacon", base64(JSON) POST body, User-Agent header.
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/sandcat.go — Sandcat default User-Agent.
- Attack: https://attack.mitre.org/techniques/T1087/002/ — ATT&CK T1087.002, net user /domain.
- Detection: none found — searched: attack.mitre.org T1087.002 detection strategy, mitre/sandcat repository files fetched above.

**References.**
- ATT&CK: T1087.002 https://attack.mitre.org/techniques/T1087/002/ — Account Discovery: Domain Account
- CAPEC: CAPEC-575 https://capec.mitre.org/data/definitions/575.html — Account Footprinting (mapped via parent T1087)
- CVE: none found — searched: attack.mitre.org T1087.002, cve.org (no vulnerability involved)

### Rule 602 — T1112 Modify Registry (remote, MS-RRP)

**Attack.** The adversary runs reg add \\host\... (or impacket reg) against a remote host: the client opens the winreg named pipe over SMB2, binds MS-RRP, opens HKLM and calls BaseRegCreateKey and BaseRegSetValue (or deletes keys and values) to change configuration, persistence or security settings.

**Signal.** DCE/RPC (here over the SMB2 winreg pipe), client to server: a request PDU (ptype 0) on a context bound to MS-RRP 338cd001-2244-31f1-aaaa-900038001003 with a write opnum: 6 BaseRegCreateKey, 7 BaseRegDeleteKey, 8 BaseRegDeleteValue, 22 BaseRegSetValue, 35 BaseRegDeleteKeyEx. Distinctive because remote registry use is mostly reads (OpenKey 15, EnumKey 9, EnumValue 10) and a remote write is an administrative change every time.

**Rule logic.** One COMPUTE event on the DCERPC_EXAMPLE typed fields: `ptype == 0`, `interface_uuid` equals the MS-RRP uuid, opnum in {22, 6, 7, 8, 35}; event 2 adds addresses; delay 0. The ptype gate keeps the plugin's copy of the opnum on responses from doubling the alerts.

**Look-alikes.** Remote reads (winreg-query: 0 alerts), service control over SMB (psexec svcctl: 0), normal SMB (smb scenario: 0). Legitimate remote writes by administrators, GPO tooling or management agents are real modifications and do alert (policy rule).

**Evasions.** SMB3 encryption of the pipe (the plugin reports smb2_encrypted and reads nothing), WMI StdRegProv over DCOM instead of MS-RRP, local reg.exe through another remote-execution channel, an RPC context bound through alter_context to a uuid the plugin did not see. Opnums 7, 8 and 35 are UNTESTED (only 6 and 22 are in the trace).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1112/ — ATT&CK T1112, reg used for remote registry modification.
- Attack: https://raw.githubusercontent.com/fortra/impacket/80e06f078c4265b36ec3f8470254f1094a2d4ac7/impacket/dcerpc/v5/rrp.py — impacket MS-RRP: interface uuid and opnums.
- Detection: https://attack.mitre.org/techniques/T1112/ — ATT&CK detection strategy for registry modification.

**References.**
- ATT&CK: T1112 https://attack.mitre.org/techniques/T1112/ — Modify Registry
- CAPEC: CAPEC-203 https://capec.mitre.org/data/definitions/203.html — Manipulate Registry Information
- CVE: none found — searched: attack.mitre.org T1112, cve.org (no vulnerability involved)

### Rules 603 and 604 — T1207 Rogue Domain Controller (DCShadow)

**Attack.** mimikatz lsadump::dcshadow registers the attacking host as a domain controller: it adds a server object named after the host under CN=Servers,CN=(site),CN=Sites in the Configuration partition over LDAP, creates its nTDSDSA (NTDS Settings) object through IDL_DRSAddEntry, then calls IDL_DRSReplicaAdd on the real DC with DRS_WRIT_REP so the real DC adds the rogue as a replication source and pulls the attacker's injected changes, and finally removes the registration.

**Signal.** Rule 603: DCE/RPC over TCP, client to server: a request PDU with opnum 5 (IDL_DRSReplicaAdd) on a context bound to DRSUAPI e3514235-4b06-11d1-ab04-00c04fc2dcd2; adding a replication source by RPC is a rare topology change, and ATT&CK names DrsReplicaAdd from a non-DC host as a DCShadow indicator. The opnum is in the clear header even when the stub is sealed. Rule 604: LDAP over TCP 389, client to server: an addRequest whose DN holds ",CN=Servers,"; server objects are created only when a DC is promoted or the site topology is changed, never by workstations.

**Rule logic.** 603: one COMPUTE event on DCERPC_EXAMPLE (`ptype == 0`, DRSUAPI uuid, `opnum == 5`), event 2 addresses, delay 0. 604: one COMPUTE event on LDAP_EXAMPLE (`operation == 8` and `em_dn_servers(object_dn)`, a case-insensitive search for ",cn=servers," in the 63-byte DN), event 2 addresses, delay 0.

**Look-alikes.** DCSync (batch-2 dcsync, DRSGetNCChanges opnum 3): 0. Normal LDAP binds and searches: 0. Real DC promotion and repadmin /add create the same objects and calls; both rules are policy rules to allow-list known DC pairs and promotion windows.

**Evasions.** Reusing an inactive DC registration (no server add), LDAP signing/sealing (SASL-wrapped LDAP: the plugin reads nothing), DRSUAPI over SMB pipes is unusual but possible, RPC over HTTP. DRSAddEntry and DRSReplicaDel are source-backed markers but are not in the trace and not covered (no fetched opnum confirmation for them). In the lab trace the reimplementation also adds NTDS Settings by LDAP (f29), which mimikatz does through DRSAddEntry: rule 604 matches it too (it holds ",CN=Servers,"), so the attack count 2 includes a lab artefact.

**Sources.**
- Attack: https://raw.githubusercontent.com/gentilkiwi/mimikatz/893aecdeceb448646dab68439e9e58238c777f6b/mimikatz/modules/lsadump/kuhl_m_lsadump_dc.c — mimikatz DCShadow: LDAP add of the server object (lines 2612–2638), nTDSDSA via IDL_DRSAddEntry (line 2542 onward), IDL_DRSReplicaAdd with DRS_WRIT_REP (line 2693).
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/7219df91-4eea-494f-88e3-780d40d2d559 — MS-DRSR IDL_DRSReplicaAdd (Opnum 5).
- Detection: https://attack.mitre.org/techniques/T1207/ — DET0276 AN0770: creation of server and nTDSDSA objects in the Configuration partition, DrsAddEntry/DrsReplicaAdd/GetNCChanges from non-DC hosts.

**References.**
- ATT&CK: T1207 https://attack.mitre.org/techniques/T1207/ — Rogue Domain Controller
- CAPEC: none found — searched: CAPEC STIX bundle mapping for T1207 (fetch_intel.py T1207 --capec)
- CVE: none found — searched: attack.mitre.org T1207, cve.org (DCShadow abuses legitimate replication)

### Rule 605 — T1615 Group Policy Discovery

**Attack.** The adversary runs Get-GPO -All, PowerView Get-DomainGPO or similar: the tool asks a DC over LDAP for every groupPolicyContainer (names, display names, gPCFileSysPath), then reads the GPO files (GPT.INI, policy files) from SYSVOL to learn security settings and attack paths.

**Signal.** LDAP over TCP (the capture's protocol column says TCP; assumed to mean LDAP on 389, which is what the lab carries), client to server: a searchRequest with scope singleLevel or wholeSubtree that is based at "CN=Policies,CN=System," or carries a filter naming "groupPolicyContainer" (objectClass or objectCategory). Distinctive because it enumerates all GPOs at once; ATT&CK names LDAP queries targeting groupPolicyContainer objects as the network signal.

**Rule logic.** One COMPUTE event on LDAP_EXAMPLE (`operation == 3`, `scope >= 1`) and `em_gpo_enum(LDAP_EXAMPLE.base_dn, tcp.p_payload, tcp.payload_len)`: a case-insensitive prefix test of the base DN, or a bounded (4096-byte) case-insensitive scan of the segment for "grouppolicycontainer" (LDAP_EXAMPLE.filter is MMT_BINARY_VAR_DATA, so the filter text is read from the payload). Event 2 adds addresses; delay 0.

**Look-alikes.** Normal LDAP user lookups and root-DSE reads (benign.pcap): 0. The SMB GPT.INI read that follows is ordinary GP processing and is deliberately not used. GPMC, RSAT, samba-tool gpo listall and management tools issue the same enumeration (heuristic).

**Evasions.** SASL signing/sealing (the default for Windows LDAP clients with Kerberos: the plugin marks sasl_wrapped and reads nothing), LDAPS, a base-scope search per known GPO GUID, gpresult (which reads the local RSoP, not LDAP), reading SYSVOL directly without LDAP, a filter split across segments. The payload branch (PowerView-style base DC=lab,DC=test, wholeSubtree, (objectCategory=groupPolicyContainer)) was tested only on a crafted trace (`lab/mmt/G1/gpo-powerview-style.pcap`, 1 alert; timing and framing not real), and a crafted base-scope read of one GPO DN (`gpo-base-read.pcap`) gave 0.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1615/ — ATT&CK T1615, Get-DomainGPO, gpresult, SYSVOL Policies path.
- Attack: https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/d943001a7defb5e0d1657085a77a0e78609be58f/Recon/PowerView.ps1 — PowerView Get-DomainGPO LDAP filter (objectCategory=groupPolicyContainer).
- Attack: https://raw.githubusercontent.com/samba-team/samba/8ae9391aa5b984b89a8de4e3527b99f1d7093d77/python/samba/netcmd/gpo.py — samba-tool gpo listall: base CN=Policies,CN=System, filter (objectClass=groupPolicyContainer).
- Detection: https://attack.mitre.org/techniques/T1615/ — DET0055 AN0152: abnormal LDAP queries targeting groupPolicyContainer objects.

**References.**
- ATT&CK: T1615 https://attack.mitre.org/techniques/T1615/ — Group Policy Discovery
- CAPEC: CAPEC-576 https://capec.mitre.org/data/definitions/576.html — Group Permission Footprinting
- CVE: none found — searched: attack.mitre.org T1615, cve.org (no vulnerability involved)

## No-rule captures

None: every G1 capture got at least one rule. The capture with the weakest network signal is T1039 (rule 600, threshold, behaviour shared with legitimate copies).

## DPI request (written here, not filed)

mmt-dpi 1.10.3 classifies none of the SMB2 traffic of `samba-ad/smb-collection.pcap` as `smb` (`probe_attrs.sh`: smb.command, smb.version, smb.p_payload, smb.payload all count 0; tshark shows 102 SMB2 frames). Request: SMB2 dissection with typed command, flags, TreeId, FileId, tree share type, and CREATE file name, so rule 600 can drop its hand parse of tcp.p_payload. The DCERPC_EXAMPLE plugin already walks SMB2 for pipes; extending it (or an SMB2 plugin) would serve.

## Deviations

- No git, no Repo Sync, no `check/` registration or `regression.sh` (Step 7) and no PR (Step 9): benchmark mode, the orchestrator commits. `cyberlab_deps.sh probe --repo "$(git rev-parse ...)"` was not run; cyberlab was not needed (no new lab).
- Container label given as `SRG_DOCKER_LABEL=attack-us26-b3r-mmt-g1=1`: `srg_docker.sh` takes key=value, so a bare name is not accepted. tshark containers I started carry the same label.
- Valgrind: not available through the shim (UNTESTED).
- Rule 606 was added after rule 601 stayed silent on another group's Caldera trace (`g3-http-c2/caldera.pcap`, Go-http-client User-Agent). Its design follows the Sandcat source (base64 JSON body, api.go lines 37, 203–204, and the httpUserAgent override at line 92), but it was written after I had seen that trace's request lines and two of its payloads, so it is not blind to that trace; the trace is reported informational only (2 alerts), never gated. `extra-606.log` ends in RESULT FAIL by construction because caldera.pcap was passed as --benign in that informational run.
- Rule 600 iteration 2 added the pipe-tree exclusion after iteration 1 alerted on winreg-query.pcap and batch-2 psexec.pcap (both gated negatives). This is a fix of a real false positive (pipe reads are not file collection), not an exclusion of a trace.
- The DPI request lives in this report instead of `docs/dpi-requests/` (no mmt-security checkout in this mode).
- No brief.md, research.md, attack-signal.md or questions.md were written: the unattended design choices (strength, attached scenarios, thresholds, rule split) are recorded only in this report.
- One no-op shell loop `for f in .../mmt-rules/*.xml; do :; done` expanded a glob over the shared mmt-rules folder; it read and copied nothing. All copies were by exact name.
- Rule 604 keys on LDAP, outside the capture's DCERPC protocol column; rule 603 is the column-aligned rule for T1207.
- Benign counts per gated run (`grep -c '^PASS benign'`): test-600-it2.log 39 (11 scenarios + own benign + 7 other G1 + 20 batch-2); test-601…606.log 40 each; extra-600.log 49 (48 other-group traces + smb), extra-601.log 48. `test-600.log` is the failed iteration 1.
- Rules files are in `examples/2026-12-06-attack-us26-batch3-rerun/mmt-rules/` (one rule per file); ids 600–606 used, 607–614 unused.
