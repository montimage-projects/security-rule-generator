# snort-G1 — issue #91 batch 3, group G1 (Snort 3), blind rule writing

**Engine:** Snort 3.7.3.0 (image `snort-rule-generator/snort:3.7.3.0` 7a0cabd7a93c, arm64; `snort.sh info`: INFO image snort-rule-generator/snort:3.7.3.0 7a0cabd7a93c 3.7.3.0).
**Skill:** snort-rule-generator v1.9.0 from the writers' clone `$SRG` at d6b1d86, run **unattended**: every design gate took the recommended answer, and the choices are recorded below. I did no push, PR, commit or git operation.
**cyberlab:** v1.8.0, local checkout `~/experiments/attack-us26-b2/cyberlab`. **Tools image:** cyberlab/tools:local (TShark 4.2.5, tcpdump 4.99.4).
**Where:** everything that ran an engine or a container ran on the DGX (`dgx-spark-remote`) under `~/experiments/attack-us26-b3/rulegen/snort-G1/`. Nothing ran on the Mac except fetching web pages and writing files. At most 3 of my own containers ran at a time: one lab run (DC, capture, client) or up to 3 Snort replay containers.
**Date:** 2026-12-06.

## Result
**Overall status: COMPLETE for the gate.** Evidence is weak for 1091401 (volume heuristic) and weak-to-medium for 1091420 (cleartext LDAP only). I wrote 5 alerting rules (+2 `flowbits:noalert` helpers) covering all 5 G1 captures. Every rule file prints `test_rule.sh` RESULT PASS with these checks: prelint, shape, lint, cyberlab provenance and verify, runtime, attack >= 1, and 0 alerts on each of 18 benign traces, which include all 8 benign-noise scenarios. Each rule also passes the `--profiles rule-test` run (checksum-bad and pcapng). Sid range used: 1091401–1091420; rev 1.

| Capture | sids | Provenance of attack trace | Attack alerts | Benign alerts (18 traces, incl. 8 benign-noise) | Extras (16: 15 attack traces + http-browse) | Gate | Evidence strength |
|---|---|---|---|---|---|---|---|
| T1039-Data_from_Network_Shared_Drive-SMB | 1091401 | real (smbclient mget vs Samba 4.19.5) | 3 | 0 | 0 | PASS | weak: volume heuristic |
| T1087.002-Account_Discovery-HTTP | 1091405 | reimplementation (Sandcat HTTP contract) | 5 | 0 | 2 on g3-http-c2/caldera.pcap (also a Caldera beacon: expected cross-hit) | PASS | medium: detects the Caldera C2 channel, not the account query |
| T1112-Modify_Registry-WINREG | 1091410 (+helper 1091411) | real (impacket reg/rrp vs Samba) | 1 | 0 | 0 | PASS | strong: spec opnum on the bound interface |
| T1207-Rogue_Domain_Controller-DCERPC | 1091415 (+helper 1091416) | reimplementation (mimikatz dcshadow wire markers) | 1 | 0 | 0 (incl. batch-2 DCSync opnum 3) | PASS | medium: reimplemented trace |
| T1615-Group_Policy_Discovery-TCP | 1091420 | reimplementation (real ldapsearch/smbclient) | 1 | 0 (incl. my MS-GPOL-shaped look-alike) | 0 | PASS | weak-to-medium: cleartext LDAP only; Windows/PowerShell default LDAP is sealed |

**Rule files:** `examples/2026-12-06-attack-us26-batch3/rules/`
- `1091401.T1039-Data_from_Network_Shared_Drive-SMB.rules`
- `1091405.T1087.002-Account_Discovery-HTTP.rules`
- `1091410.T1112-Modify_Registry-WINREG.rules`
- `1091415.T1207-Rogue_Domain_Controller-DCERPC.rules`
- `1091420.T1615-Group_Policy_Discovery-TCP.rules`

**HOME_NET:** does not apply. All five rules use `any any` addresses, so benign-noise ran with the stock variables, and I did not need the batch-2 HOME_NET 198.51.100.160/28 override.

## Fairness statement
- **Given (all I was told):** the five G1 capture metadata lines: group, capture, tactic, technique, sub, origin, attack, protocol and tool.
- **Looked at:**
  - ATT&CK pages fetched this run with `fetch_intel.py` (T1039, T1087.002, T1112, T1207, T1615, plus `--capec`), the ATT&CK detection strategies DET0055, DET0129, DET0276 and DET0410, and CAPEC 203, 575, 576 and 639.
  - Microsoft specs: MS-RRP opnums 6 and 22, MS-DRSR IDL_DRSReplicaAdd opnum 5, MS-GPOL GPO Search, and MS-SMB2 CREATE request.
  - CAR-2014-11-005; dcshadow.com; Caldera's Sandcat docs and the mitre/sandcat `gocat/contact/api.go`; the Corelight and ExtraHop Caldera detection write-ups; impacket `rrp.py`/`drsuapi.py`, for the interface UUIDs.
  - The batch-3 G1 lab traces and README, the batch-2 refresh traces and the benign-noise set, plus other groups' batch-3 traces as cross-protocol negatives.
  - The batch-2 `snort-G1.md` report, for its structure only.
- **Not touched:** nothing under `~/datasets/`, no US26 or CSE-CIC-IDS2018 pcap or CSV, no paper per-technique result, and no other writer's work dir or rule file of this batch (I listed the shared `rules/` folder to name my files but did not open the others). A glob in my copy step (`10914*.rules`) also copied the snort-G2 files 1091450–1091485 into my DGX work dir. I never opened or loaded them, and I deleted them. I did no tuning on dataset traffic.

## Lab method and provenance labels
- **Batch-3 G1 lab traces** (built by the lab builder, `~/experiments/attack-us26-b3/traces/`, `G1-MANIFEST.tsv`; README in `lab/shared/G1/README.md`):
  - smb-collection (real) sha256 3372a2ea…a3e2
  - winreg-modify (real) 18213800…71c7
  - dcshadow (reimplementation) 4bcffcff…cee
  - gpo-discovery (reimplementation) 2d59ee6b…98fb
  - caldera-beacon (reimplementation) 65e07660…d877
  - benign: smb-collection-benign, winreg-query, benign and http-browse (all real)
- **Extra lab traces I generated** (real tools; they are not crafted). I copied the samba-ad lab to `rulegen/snort-G1/labs/samba-ad-lookalike` under its own compose project, `cyberlab-attack-us26-b3-snort-g1-samba-ad`, and added two modes with `lab/snort/G1/addmodes.py`. Both runs printed `cyberlab run` → RESULT PASS and are copied with provenance, `verify.json` and `SHA256SUMS` to `lab/snort/G1/`:
  - `gpo-refresh-benign.pcap` (sha256 5304090b…61dc): an MS-GPOL GPO Search-shaped lookup with a `(|(distinguishedName=…))` filter and the spec's attribute list including gPCFileSysPath, plus a GPT.INI read. It is the T1615 look-alike.
  - `smb-browse-benign.pcap` (sha256 6fc3a59a…790a): list a share, enter a folder, open two documents. It is the T1039 look-alike.
- **Batch-2 traces:** the same pcaps as `~/experiments/attack-us26-b2/refresh/traces/`, passed from `refresh/labs/<lab>/out/` (identical sha256, checked) because only that directory has the `verify.json` that `test_rule.sh` requires:
  - benign-noise ×8 (reimplementation, benign library)
  - samba-ad benign, forced-auth benign and wan-benign (real-tool)
  - loic benign (reimplementation)
  - batch-2 samba-ad attack traces (dcsync, dcsync-nopriv, psexec, qwinsta, share-removal, trust-discovery) as `--extra` negatives
- **Gate set for every rule:**
  - `--benign` (18 traces): b3 samba-ad benign, smb-collection-benign and winreg-query; caldera-http http-browse; my gpo-refresh-benign and smb-browse-benign; b2 samba-ad benign, forced-auth benign, forced-auth wan-benign and loic benign; the 8 benign-noise traces (browser-cdn-burst, dns, internet-scan, rdp, smb, tls-retry-reset, tls-retry-reset-nat, win-keepalive).
  - `--extra` (16 traces): the other G1 attack traces (and, for the non-HTTP rules, http-browse), the g3-http-c2 traces and the b2 samba-ad attack traces; 15 of them are attack traces.
- **Checksum mode:** the gate uses `-k none`, the default. In Snort's own default (`-k all`) every lab trace gives 0 alerts because the captured checksums are offloaded. The profile runs confirm that this comes from the capture path, not the rule.

## Per-technique table
| Capture | Rule(s) | Provenance | Attack alerts | Benign alerts | Gate verdict |
|---|---|---|---|---|---|
| T1039-Data_from_Network_Shared_Drive-SMB | 1091401 | real | smb-collection 3 | 0 on all 18 (smb-browse-benign 0, smb-collection-benign 0, benign-noise 0×8) | RESULT PASS; profiles PASS |
| T1087.002-Account_Discovery-HTTP | 1091405 | reimplementation | caldera-beacon 5 (one per beacon) | 0 on all 18 (http-browse 0, browser-cdn-burst 0) | RESULT PASS; profiles PASS |
| T1112-Modify_Registry-WINREG | 1091410, helper 1091411 | real | winreg-modify 1 (the BaseRegSetValue frame) | 0 on all 18 (winreg-query 0) | RESULT PASS; profiles PASS |
| T1207-Rogue_Domain_Controller-DCERPC | 1091415, helper 1091416 | reimplementation | dcshadow 1 (the opnum-5 frame) | 0 on all 18; b2 dcsync/dcsync-nopriv extras 0 | RESULT PASS; profiles PASS |
| T1615-Group_Policy_Discovery-TCP | 1091420 | reimplementation | gpo-discovery 1 | 0 on all 18 (gpo-refresh-benign 0) | RESULT PASS; profiles PASS |

**Design choices taken unattended:**
- **1091401:** `detection_filter:track by_src,count 4,seconds 30`, which fires from the 3rd open because Snort counts each match twice. `count 3` (fires from the 2nd open) alerted once on the 2-file browse trace. I did not tune further: there is no 3-file benign trace.
- **1091405:** I did not make the User-Agent mandatory, because Corelight reports Sandcat builds with a Go User-Agent.
- **1091410:** opnum 22 only. I did not add opnum 6, because a rule-option list was rejected (below) and SetValue is the write itself.
- **1091415:** opnum 5 only.
- **1091420:** the filter shape, not the gPCFileSysPath attribute. The attribute is in the benign MS-GPOL lookup too.

## How the attack works and how the rule detects it

### Rule 1091401 — T1039 Data from Network Shared Drive (SMB)

**Attack.** The adversary maps a remote share with net use or smbclient, lists it and copies every file of interest back to the compromised host before exfiltration. On the wire this is one SMB session: a TREE_CONNECT to a data share, directory queries, then for each file a CREATE (open), READ and CLOSE, back to back.

**Signal.** SMB2 over TCP 445, client to server: SMB2 CREATE requests (command 0x0005, request StructureSize 57) that open an existing file read-only. That means CreateDisposition FILE_OPEN, CreateOptions FILE_NON_DIRECTORY_FILE, and DesiredAccess with FILE_READ_DATA but without FILE_WRITE_DATA. The rule needs 3 or more of them from one client within 30 s. It is distinctive because ordinary work opens one or two documents at a time, while a collection sweep opens many files in a few milliseconds. Directory opens and named-pipe opens are excluded: pipes are opened read/write. Evidence is weak: this is a volume heuristic, not a content signature.

**Rule logic.** `alert tcp any any -> any 445`, `flow:to_server,established`, then these checks at fixed offsets in pkt_data:
- `|FE|SMB` at offset 4 and command `|05 00|` at offset 16;
- `|39 00|` at offset 68;
- `byte_test` that DesiredAccess (offset 92) has bit 0x1 and lacks 0x2;
- CreateDisposition (offset 104) = 1;
- CreateOptions (offset 108) has 0x40;
- `detection_filter:track by_src,count 4,seconds 30`.

Measured on Snort 3.7.3.0, each match increments the detection_filter counter twice. With 5 matches, count 1/2/3/4/5/6 gave 5/4/4/3/3/2 alerts, which fits that model exactly. So `count 4` fires from the **3rd** read-only file open in 30 s: the 5-file sweep alerts 3 times, the 2-file browse 0 times, a margin of one file. The cause of the double count is not established: `flow:...,no_stream` gave 0 matches and `only_stream` the same count as plain.

**Look-alikes.** These fire and cannot be told apart, because they are the same wire behaviour as the attack:
- backup agents, robocopy or xcopy of a folder, offline-files sync, and an Explorer copy of several files;
- a user opening 3 or more documents within 30 s.

Silent in the tests: a single-file get, a 2-document browse, sysvol listing plus file write and read, GPT.INI reads, and pipe opens (psexec, winreg, qwinsta).

**Evasions.** Missed:
- slowing the sweep below 3 opens per 30 s;
- SMB3 encryption, which hides the whole PDU;
- SMB1 (another header);
- read/write opens;
- compounded requests whose first PDU is not the CREATE;
- NetBIOS framing on 139 (the rule watches 445 only).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1039/ — ATT&CK: adversaries collect files from network shares before exfiltration.
- Detection: https://attack.mitre.org/detectionstrategies/DET0410/ — DET0410: monitor file access to network shares followed by unusual read or copy operations and large data transfer.
- Detection: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e8fb45c1-a03d-44ca-b7ae-47385cfd7997 — MS-SMB2 CREATE request layout (DesiredAccess, CreateDisposition, CreateOptions) used for the offsets.

**References.**
- ATT&CK: T1039 https://attack.mitre.org/techniques/T1039/ — Data from Network Shared Drive
- CAPEC: CAPEC-639 https://capec.mitre.org/data/definitions/639.html — Probe System Files (searching accessible files for sensitive information)
- CVE: none found — searched: attack.mitre.org T1039, cve.org (generic file collection exploits no vulnerability)

### Rule 1091405 — T1087.002 Account Discovery: Domain Account (HTTP, Caldera)

**Attack.** A Caldera Sandcat agent on a compromised Windows host beacons to the Caldera server over HTTP. The server tasks it with the "net user /domain" ability (domain account discovery). The agent runs it and posts the base64-encoded results on its next beacon. The capture's protocol column says HTTP, so I targeted the Caldera C2 channel that carries the discovery. The `net user /domain` command and its output are base64 inside base64 JSON and have no stable cleartext form.

**Signal.** HTTP request, client to server: method POST to the exact URI `/beacon` (bufferlen 7) with a request body that starts with `eyJ` (base64 of `{"`, Sandcat's base64(JSON) profile/result encoding; `API_BEACON = "/beacon"` in gocat/contact/api.go). It is distinctive because a bare `/beacon` path with a base64-JSON body is Sandcat's hard-coded API contract; browsers and web APIs do not post base64-wrapped JSON to that path. The default Sandcat User-Agent (Chrome/60.0.3112.113) is present in the lab trace but is **not** required, since it is configurable and some builds use a Go client User-Agent.

**Rule logic.** `alert http any any -> any any`, `flow:to_server,established`, `http_method; content:"POST",depth 4`, `http_uri; content:"/beacon",depth 7; bufferlen:7`, `http_client_body; content:"eyJ",depth 3`. There is no threshold: one alert per beacon (5 in the trace).

**Look-alikes.** Web-analytics "beacon" endpoints (navigator.sendBeacon) usually post plain JSON or form data to longer paths. They do not match unless the body is base64 JSON and the path is exactly /beacon. A JWT posted raw as the body to /beacon would match, which I judge rare. Browsing (http-browse), the browser-cdn-burst scenario and the other C2 traces in g3-http-c2 (Covenant, msf-http, regsvr32, social) were silent. It fired on g3-http-c2/caldera.pcap, which is also a Caldera Sandcat beacon, so that is a true positive for the C2 channel.

**Evasions.** Missed:
- an operator who changes the beacon path or the encoding (Caldera allows custom C2 contact profiles);
- HTTPS or the other Sandcat contacts (TCP, UDP, DNS, websocket, GitHub/Slack);
- an encrypted body.

The rule does not identify the account-discovery ability itself: any Sandcat beacon alerts.

**Sources.**
- Attack: https://caldera.readthedocs.io/en/latest/plugins/sandcat/Sandcat-Details.html — Sandcat agent beacons to the C2 over HTTP; default User-Agent Chrome/60.0.3112.113.
- Attack: https://raw.githubusercontent.com/mitre/sandcat/master/gocat/contact/api.go — `API_BEACON = "/beacon"`, JSON profile, base64 encoding.
- Detection: https://corelight.com/blog/understanding-and-detecting-mitre-caldera-with-zeek — Sandcat C2 uses the "/beacon" URI with base64-encoded payloads; the Zeek detector keys on URI and User-Agent.
- Detection: https://www.extrahop.com/resources/detections/caldera-cc-sandcat-beaconing — vendor detection of Caldera Sandcat HTTP beaconing.

**References.**
- ATT&CK: T1087.002 https://attack.mitre.org/techniques/T1087/002/ — Account Discovery: Domain Account
- CAPEC: CAPEC-575 https://capec.mitre.org/data/definitions/575.html — Account Footprinting ("net user", "dsquery")
- CVE: none found — searched: attack.mitre.org T1087.002, Caldera docs, cve.org (C2 tooling, no vulnerability)

### Rules 1091410 and 1091411 — T1112 Modify Registry (WINREG / MS-RRP)

**Attack.** With valid credentials, the adversary runs `reg add \\host\…` or an equivalent tool such as impacket reg. Over an SMB session it opens the `\pipe\winreg` named pipe, binds the MS-RRP interface (338cd001-2244-31f1-aaaa-900038001003), opens a hive (OpenLocalMachine), creates or opens a key (BaseRegCreateKey, opnum 6) and writes a value (BaseRegSetValue, opnum 22). This changes the remote host's registry for persistence or defence evasion.

**Signal.** SMB on TCP 139 or 445, client to server. First a DCE/RPC bind or alter_context PDU (ptype 11–14) carrying the MS-RRP UUID (wire bytes `01 d0 8c 33 44 22 f1 31 aa aa 90 00 38 00 10 03`). Then, on the same TCP connection, a DCE/RPC request PDU (`05 00 00`, first-fragment flag, little-endian data representation `10 00 00 00`) with opnum 22 at header offset 22. It is distinctive because remote registry reads (OpenKey 15, QueryValue, EnumKey 9 and EnumValue 10, as in winreg-query) never use opnum 22; only a remote write does.

**Rule logic.** Helper 1091411 sets the flowbit `us26b3.winreg_bound` with `flowbits:noalert`. It matches `|FE|SMB` at offset 4, then `|05 00|` followed by a packet type between 11 and 14, then the UUID. Rule 1091410 then checks `flowbits:isset`, `|FE|SMB` at offset 4, then `|05 00 00|`, then `byte_test` that the first-fragment flag is set, then `|10 00 00 00|` within 4, then `|16 00|` at distance 14 within 2. **Feasibility deviation:** I first tried Snort's `dce_iface:uuid …; dce_opnum:22` with the dce_smb inspector. It matched only the first winreg session and never the second session, which carries opnums 6 and 22 and starts with a DCE/RPC auth3 (authenticated bind). The same happened for DRSUAPI on dce_tcp (auth level privacy). Authentication is the likely cause but is not established. The rule therefore reads the DCE/RPC header bytes in pkt_data. The list form `dce_opnum:"6,22"` is also rejected by the 3.7.3.0 parser.

**Look-alikes.**
- Legitimate remote registry administration (GPMC, SCCM or admin scripts that set values remotely) fires and is not told apart; CAR-2014-11-005 treats any remote Create or SetValue as worth review.
- The flowbit is per TCP connection, not per pipe or context. If a connection binds winreg and later calls opnum 22 on another interface (for example svcctl on the same SMB session, as in winreg-modify), the rule would fire on that call.
- Silent: remote registry reads (winreg-query), psexec/svcctl, qwinsta, and DCSync.

**Evasions.** Missed:
- SMB3 encryption, which hides the PDU;
- DCE/RPC fragmentation where the opnum is not in the first fragment;
- a big-endian data representation;
- other write opnums (BaseRegCreateKey 6, DeleteKey 7, DeleteValue 8, RestoreKey);
- WMI StdRegProv over DCOM, or remote PowerShell instead of MS-RRP.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1112/ — the Reg utility can modify a remote registry over SMB and RPC (Remote Registry service).
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rrp/2b61fa7e-2a38-46ce-a186-7c91b3ed1b61 — MS-RRP 3.1.5.22 BaseRegSetValue (Opnum 22).
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/impacket/dcerpc/v5/rrp.py — `MSRPC_UUID_RRP = 338CD001-2244-31F1-AAAA-900038001003` v1.0.
- Detection: https://car.mitre.org/analytics/CAR-2014-11-005/ — CAR Remote Registry: flows to port 445 on the WINREG pipe whose function is Create* or SetValue*.

**References.**
- ATT&CK: T1112 https://attack.mitre.org/techniques/T1112/ — Modify Registry
- CAPEC: CAPEC-203 https://capec.mitre.org/data/definitions/203.html — Manipulate Registry Information
- CVE: none found — searched: attack.mitre.org T1112, cve.org (credentialed remote registry use, no vulnerability)

### Rules 1091415 and 1091416 — T1207 Rogue Domain Controller (DCShadow, DCERPC)

**Attack.** DCShadow (mimikatz `lsadump::dcshadow`) uses Domain Admin or KRBTGT-level rights. It registers the attacker's machine as a domain controller by adding a server object and an nTDSDSA object in the Configuration partition and setting replication SPNs. It then binds DRSUAPI (e3514235-4b06-11d1-ab04-00c04fc2dcd2) on a real DC and calls IDL_DRSReplicaAdd (opnum 5), so the DC adds the rogue DC as a replication source and pulls the attacker's changes. The rogue registration is removed afterwards.

**Signal.** DCE/RPC over TCP on the dynamic port that the endpoint mapper returned, client to server. A bind or alter_context (ptype 11–14) carrying the DRSUAPI UUID (wire bytes `35 42 51 e3 06 4b d1 11 ab 04 00 c0 4f c2 dc d2`), then on that connection a request PDU (first fragment, little-endian) with opnum 5 at header offset 22. It is distinctive because only domain controllers, or an administrator running repadmin /add, ask a DC to add a replication source. The opnum stays in clear in the PDU header even when the stub is sealed (auth level privacy, as in the trace).

**Rule logic.** Helper 1091416 sets the flowbit `us26b3.drsuapi_bound` with `flowbits:noalert`. It matches `|05 00|` at depth 2, then `byte_test` that the packet type is between 11 and 14, then the UUID. Restricting the packet type keeps the endpoint-mapper map request, whose tower also carries the DRSUAPI UUID, from setting the flowbit. Rule 1091415 then checks `flowbits:isset`, `|05 00 00|` at depth 3, the first-fragment flag, `|10 00 00 00|` at offset 4 and `|05 00|` at offset 22. I used the same pkt_data fallback because `dce_iface`/`dce_opnum` never matched these sealed requests in 3.7.3.0.

**Look-alikes.**
- Legitimate DC-to-DC replication topology changes (KCC on a DC, repadmin /add, DC promotion) send the same call, and the rule cannot tell them apart. Analysts should allow-list DC source addresses: the rule uses `any any` because the lab has no DC inventory, so it is the source host that makes an alert suspicious.
- Silent: DCSync (DRSUAPI opnum 3, batch-2 dcsync and dcsync-nopriv) and normal domain activity.

**Evasions.** Missed:
- DRSUAPI over SMB named pipes;
- fragmented requests whose first fragment is not in the segment;
- big-endian data representation;
- the KCC-triggered variant, where the rogue DC waits for a real DC's own replication instead of calling DRSReplicaAdd.

The LDAP registration step (nTDSDSA add) is not keyed by this rule.

**Sources.**
- Attack: https://www.dcshadow.com/ — DCShadow registers server and nTDSDSA objects and pushes data with DRSReplicaAdd; only DCs call DRSUAPI DsAddEntry or DsReplicaAdd.
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/7219df91-4eea-494f-88e3-780d40d2d559 — MS-DRSR 4.1.19 IDL_DRSReplicaAdd (Opnum 5) adds a replication source reference for an NC.
- Detection: https://attack.mitre.org/detectionstrategies/DET0276/ — DET0276 / AN0770: replication RPC calls (DrsAddEntry, DrsReplicaAdd, GetNCChanges) from non-DC hosts; DRS SPN E3514235-4B06-11D1-AB04-00C04FC2DCD2.

**References.**
- ATT&CK: T1207 https://attack.mitre.org/techniques/T1207/ — Rogue Domain Controller
- CAPEC: none found — searched: fetch_intel.py T1207 --capec (no pattern maps to T1207)
- CVE: none found — searched: attack.mitre.org T1207, dcshadow.com, cve.org (abuse of legitimate replication, no vulnerability)

### Rule 1091420 — T1615 Group Policy Discovery (TCP / LDAP)

**Attack.** The adversary enumerates every Group Policy object of the domain, to find privilege-escalation paths and security settings, with Get-DomainGPO, Get-GPO -All, gpresult-style tooling or ldapsearch. It sends an LDAP search of `CN=Policies,CN=System,<domain>` for all groupPolicyContainer objects, then reads each GPO's files (GPT.INI) from SYSVOL over SMB. The capture's protocol column says TCP; LDAP over TCP 389 is the targeted carrier.

**Signal.** LDAP over TCP 389 or 3268, client to server: a cleartext search filter with an equality match (BER tag `a3`) whose attribute is objectClass or objectCategory and whose value is `groupPolicyContainer`. It is distinctive because the Group Policy client itself (MS-GPOL GPO Search) requests the GPOs it needs by distinguishedName, with a `(|(distinguishedName=…))` filter. A class-wide groupPolicyContainer filter is therefore an enumeration, not policy processing.

**Rule logic.** `alert tcp any any -> any [389,3268]`, `flow:to_server,established`, `content:"groupPolicyContainer",nocase,fast_pattern`, `pcre:"/\xa3[\x00-\x7f]\x04(\x0bobjectClass|\x0eobjectCategory)\x04\x14groupPolicyContainer/i"`. There is no threshold: one alert per search.

**Look-alikes.**
- Silent: my MS-GPOL-shaped lookup (gpo-refresh-benign: DN filter plus gPCFileSysPath plus a GPT.INI read) and normal LDAP user lookups.
- GPMC, RSAT (Get-GPO -All) and AD audit tools used by administrators send the same enumeration and fire: a presence-of-enumeration signal that needs analyst context.

**Evasions.** Missed:
- SASL sign+seal LDAP, the Windows default with Kerberos or Negotiate (ADSI, PowerView), which hides the filter: the rule sees only cleartext or simple-bind LDAP;
- LDAPS on 636;
- substring or presence filters (`(objectClass=groupPolicy*)`), long-form BER lengths and extensible matches;
- reading SYSVOL\Policies directly over SMB without LDAP.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1615/ — Group Policy Discovery via gpresult and Get-DomainGPO; GPOs live under \\<DOMAIN>\SYSVOL\<DOMAIN>\Policies.
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpol/b0e5c9e8-e858-4a7a-a94a-4a3d0a9d87a2 — MS-GPOL GPO Search: the client's search uses base cn=policies,cn=system and a distinguishedName filter.
- Detection: https://attack.mitre.org/detectionstrategies/DET0055/ — DET0055 / AN0152: abnormal LDAP queries targeting groupPolicyContainer objects (NSM: LDAP filters targeting groupPolicyContainer).

**References.**
- ATT&CK: T1615 https://attack.mitre.org/techniques/T1615/ — Group Policy Discovery
- CAPEC: none found — searched: fetch_intel.py T1615 --capec (only Group Permission Footprinting, pattern 576, which covers local group listing such as "net localgroup", not GPO enumeration, so I rejected it)
- CVE: none found — searched: attack.mitre.org T1615, cve.org (discovery, no vulnerability)

## No-rule captures
None. All five captures got a rule.

## Deviations
- **dce_iface/dce_opnum not usable:** the Snort 3.7.3.0 DCE/RPC rule options never matched the requests of the authenticated DCE/RPC sessions in the lab traces (authentication is the likely cause, not established), and `dce_opnum:"6,22"` lists are rejected. I fell back to raw pkt_data DCE/RPC header matching plus per-connection flowbits.
- **Helper rules:** 1091410 and 1091415 each share their file with one `flowbits:noalert` helper (sids 1091411 and 1091416), as the skill allows.
- **detection_filter double counting (1091401):** each match counts twice in 3.7.3.0, so `count 4` means 3 opens (measured values above).
- **Batch-2 traces from `refresh/labs/*/out/`:** identical sha256 to `refresh/traces/`, used for their verify.json.
- **Container labels:** only my tshark runs carried the `attack-us26-b3-snort-g1` label. The `snort.sh` replay containers (hardened, `--rm`) and the cyberlab lab run (compose project `cyberlab-attack-us26-b3-snort-g1-samba-ad`) did not, so they are identifiable by name, not by label.
- **Cleanup:** the two look-alike lab images I built (`cyberlab-attack-us26-b3-snort-g1-samba-ad-{victim,generator}`) were removed after the runs; no container of mine is left.
- **Step 7 (register_test.sh, regression.sh) not run:** blind-writer scope, no change to the git state.
- **Evidence and logs stay on the DGX:**
  - `~/experiments/attack-us26-b3/rulegen/snort-G1/{gate.log,profiles.log,evidence/}`
  - draft and experiment rules under the same dir (`draft/`, `exp.rules`, `dfc*.rules`; during experiments I briefly used scratch sids 1091480–1091499, outside my range, only in throwaway files on the DGX that were never loaded with other writers' rules; no delivered file uses them)

## Exact test commands (on the DGX)
```bash
. ~/experiments/attack-us26-b3/bin/env.sh; cd $B3/rulegen/snort-G1; S=$SRG/skills/snort-rule-generator/scripts
bash gate.sh        # per rule: $S/test_rule.sh --rule rules/<sid>.*.rules --sid <sid> --attack <attack> --benign <18 traces> --extra <16 traces> --evidence evidence/<sid>
bash prof.sh        # per rule: test_rule.sh ... --profiles rule-test --cyberlab $CYBERLAB_DIR/skills/cyberlab/scripts (lab out/ copies in labcopy/)
CYBERLAB_TIMEOUT=600 $CYBERLAB_DIR/skills/cyberlab/scripts/cyberlab run labs/samba-ad-lookalike gpo-refresh-benign   # and smb-browse-benign
```
