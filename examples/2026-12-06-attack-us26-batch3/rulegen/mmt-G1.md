# MMT-Security rules: issue #91 batch 3, group G1 (Active Directory / SMB / DCERPC, Samba AD lab)

Engine: **MMT-Security 1.2.20 (a78a4fd)** with **MMT-DPI 1.10.3 (6a0afb46)**, Docker image `attack-us26-b2/mmt:1.2.20` (arm64). It ran through the `mmt-test-rule` / `dpi-lookup` shim (`~/experiments/attack-us26-b2/bin/`, sourced through `~/experiments/attack-us26-b3/bin/env.sh`).
Skill: `mmt-rule-generator` v1.17.0, run **unattended**, once per technique. Every design choice was taken by the writer and is recorded below.
Where: **every engine run, capture and test ran on the DGX (`dgx-spark-remote`, Ubuntu 24.04 arm64).** Nothing was compiled or run on the Mac. The rule XML and this report were written on the Mac and copied to the DGX work dir `~/experiments/attack-us26-b3/rulegen/mmt-G1/` for testing.
Git: none. No add, commit, push, PR or issue. The orchestrator commits.

**Overall status: PARTIAL.** Each of the 5 rules (ids 380 to 384) passes its full gate on its own:
- compile with -Werror, lint and runtime;
- fires on every attack trace;
- 0 alerts on 52 or 53 benign and cross-protocol traces, which include all 8 cyberlab benign-noise scenarios;
- the same verdict on the cyberlab `rule-test` capture profiles (pcapng and checksum-bad).

The status is PARTIAL for two reasons:
1. **DPI WORKAROUND on all five rules.** MMT-DPI 1.10.3 dissects no SMB2, DCE/RPC or LDAP fields (`dpi-lookup proto smb` lists only SMB1 `smb.command`; `smb2`, `winreg` and `drsuapi` are missing; `dcerpc` and `ldap` have only the generic `p_payload`). Rules 380, 382, 383 and 384 therefore hand-parse `tcp.p_payload`. Rule 381 parses `tcp.p_payload` because the HTTP body sits in a separate TCP segment, and `http.data` was extracted 0 times on this build.
2. **Not run:** `--valgrind` (the shim wraps the docker client) and the skill's Step 7 (`check/` integration) and Step 9 (PR), because this run uses no git.

## Fairness statement

**Given:** only the five G1 technique ids and their capture metadata lines (group, capture, tactic, technique, sub, origin, attack, protocol, tool), plus the brief.

**Looked at (all fetched in this run):**
- `fetch_intel.py` ATT&CK pages T1039, T1087.002, T1112, T1207 and T1615.
- The MITRE CAPEC STIX bundle (`--capec`) and the CAPEC pages 203, 575, 576 and 639. CAPEC-576 was rejected: its page describes user-group permission footprinting, not Group Policy.
- Tool and protocol sources:
  - fortra/impacket `dcerpc/v5/rrp.py`, `dcerpc/v5/drsuapi.py`, `examples/reg.py` and `smb3structs.py`;
  - samba-team/samba `librpc/idl/winreg.idl` and `librpc/idl/drsuapi.idl`;
  - gentilkiwi/mimikatz `modules/lsadump/kuhl_m_lsadump_dc.c`;
  - mitre/sandcat `gocat/contact/api.go` and `gocat/sandcat.go`;
  - PowerShellMafia/PowerSploit `Recon/PowerView.ps1`;
  - the Samba smbclient man page, RFC 4511 and Open Group DCE 1.1 RPC chapter 12.
- The batch-2 G3 rules 360, 367 and 369 (batch 2, not this batch) as a pattern for the DCE/RPC and LDAP parsing. Batch-2 rules 340 and 356 as a pattern for the HTTP payload idiom.
- The G1 lab README and the G1 traces under `~/experiments/attack-us26-b3/traces/`, inspected with tshark in `cyberlab/tools:local`.

**Not touched:**
- nothing under `~/datasets/`;
- no US26 or CSE-CIC-IDS2018 pcap, CSV or label;
- no paper per-technique table;
- no other writer's work dir, and no other batch-3 rule file. The other writers' dirs under `rulegen/` on the DGX were seen in one `ls` of the parent dir and never opened.

Rules were tuned only on the batch-3 lab traces, the batch-2 refresh traces (samba-ad, forced-auth, benign-noise) and the extra lab traces described next.

## Lab method and provenance

- **Traces used:**
  - the G1 lab traces built by the lab builders: `traces/samba-ad/*` (real Samba 4.19.5 AD DC with a real impacket 0.12.0, smbclient or ldap-utils client) and `traces/caldera-http/*`;
  - the batch-2 refresh traces;
  - three extra traces of my own, described next.
- **Extra traces:** I ran my own copy of the G1 samba-ad lab: `~/experiments/attack-us26-b3/rulegen/mmt-G1/lab-samba-ad`, compose project `cyberlab-attack-us26-b3-mmt-g1-samba-ad`, containers labelled `attack-us26-b3-mmt-g1`, 3 containers. Three modes were added to its `run.sh`, each recorded with `cyberlab run` (cyberlab 1.8.0, verify PASS) and profiled with `cyberlab profile --set rule-test` (PASS):
  - `smb-files-benign.pcap` (**real**, smbclient): one session that lists the share and copies three single files. This is a boundary benign for the rule-380 threshold. It was needed because the builders' `smb-collection-benign.pcap` is a failed open (STATUS_OBJECT_NAME_NOT_FOUND, no READ).
  - `gpo-objcat.pcap` (**real**, ldapsearch): the PowerView form of the GPO search, `(objectCategory=groupPolicyContainer)`, as a subtree search from the domain root.
  - `gpo-base-benign.pcap` (**real**, ldapsearch): two base-scope reads of the default GPO objects by DN. This is a look-alike benign.
  - `winreg-net-setvalue.pcap` (**real**, Samba 4.17.12 `net rpc registry createkey` and `setvalue`): exercises rule 382's SMB2 IOCTL (FSCTL_PIPE_TRANSCEIVE) path. The impacket trace uses SMB2 WRITE. LSARPC is bound on another pipe of the same connection first.
  - Files: `lab/mmt/G1/pcap/` (each < 20 KB, with `SHA256SUMS`, provenance, `verify.json` and docs), the lab changes in `lab/mmt/G1/lab-samba-ad-mmt-g1/`, and the test drivers `runtest.sh` and `profrun.sh`.
- **Provenance labels:**
  - **real**: real open-source tools on the wire;
  - **reimplementation**: the wire markers of a Windows-only or C2 tool reproduced from public source. These are dcshadow.pcap (mimikatz), gpo-discovery.pcap (Get-GPO behaviour with real ldapsearch and smbclient) and caldera-beacon.pcap (the Sandcat HTTP contract);
  - **crafted**: none used.
- **Benign set, passed as `--benign` on every rule** (via `runtest.sh`):
  - the 8 cyberlab benign-noise scenarios (browser-cdn-burst, dns, internet-scan, rdp, smb, tls-retry-reset, tls-retry-reset-nat, win-keepalive);
  - every batch-3 G1 trace except the rule's own attack trace;
  - the batch-2 samba-ad set (benign, dcsync, dcsync-nopriv, psexec, qwinsta, share-removal, trust-discovery) and forced-auth (benign, fixed-challenge);
  - my three extra traces;
  - the batch-3 G2 http-delivery and smtp-delivery traces and the G3 traces (g3-faketls, g3-http-c2, g3-tls-c2, g3-xmrig-stratum) as cross-protocol negatives.

  That is 53 benign traces per rule, and 52 for rules 382 and 384, which have two attack traces each. For rule 381, the G3 `g3-http-c2/caldera.pcap` turned out to be another Caldera Sandcat reimplementation (G3 T1041 exfiltration over C2). It was moved to the attack side as a cross-group true positive, so 381 also has 52 benign traces. None of the rules uses HOME_NET or EXTERNAL_NET, so the benign-noise addressing (198.51.100.160/28) needs no override.
- **DPI attribute check:**
  - `dpi-lookup check` printed OK for all 7 attributes the rules read (7/7 found): `tcp.p_payload`, `tcp.payload_len`, `tcp.src_port`, `tcp.dest_port`, `ip.src`, `ip.dst` and `meta.utime`.
  - `probe_attrs.sh` found all 7 extracted (non-zero) on every attack trace. Packets with `tcp.p_payload`: smb-collection 102, winreg-modify 82, dcshadow 21, gpo-discovery 47, gpo-objcat 5, caldera-beacon 20.
  - It also found `http.method`, `http.uri` and `http.user_agent` extracted 5 times on caldera-beacon.
  - It found `http.data` 0 times, and `ldap.p_payload` 0 times on gpo-discovery. These two are the reason rules 381 and 384 read `tcp.p_payload`.

## Per-technique results

| Capture (metadata) | Rule | Provenance of evidence | Attack alerts | Benign alerts (38 traces incl. 8 benign-noise) | Profiles (pcapng, checksum-bad) | Gate |
|---|---|---|---|---|---|---|
| T1039 Data from Network Shared Drive, SMB (Comando Net Use) | 380 smb_share_bulk_file_read | real (smbclient recurse mget vs Samba AD) | smb-collection: 1 | 0 on all 53 (incl. smb-files-benign: 3 files) | same verdicts | PASS (PARTIAL: WORKAROUND, threshold heuristic) |
| T1087.002 Account Discovery, HTTP (Caldera, net) | 381 caldera_sandcat_http_beacon | reimplementation (Sandcat HTTP contract) | caldera-beacon: 5 (one per beacon); cross-group G3 caldera.pcap: 2 of 3 /beacon POSTs | 0 on all 52 | same verdicts | PASS (PARTIAL: payload parse) |
| T1112 Modify Registry, WINREG (reg remote) | 382 winreg_remote_registry_write | real (impacket reg/rrp vs Samba AD, SMB2 WRITE; Samba net rpc registry, SMB2 IOCTL) | winreg-modify: 2 (CreateKey f112, SetValue f118); winreg-net-setvalue: 2 (CreateKey f56, SetValue f108) | 0 on all 52 (incl. winreg-query) | same verdicts | PASS (PARTIAL: WORKAROUND) |
| T1207 Rogue Domain Controller, DCERPC (mimikatz) | 383 dcshadow_drsuapi_replica_add | reimplementation (DRSUAPI bind and raw DRSReplicaAdd vs Samba AD) | dcshadow: 1 (f56) | 0 on all 53 (incl. dcsync, dcsync-nopriv) | same verdicts | PASS (PARTIAL: WORKAROUND) |
| T1615 Group Policy Discovery, TCP (PowerShell) | 384 ldap_gpo_enumeration | reimplementation (real ldapsearch); extra real objectCategory variant | gpo-discovery: 1; gpo-objcat: 1 | 0 on all 52 (incl. gpo-base-benign, trust-discovery) | same verdicts | PASS (PARTIAL: WORKAROUND, cleartext-LDAP assumption) |

**Total: 5 rules, one per capture, all RESULT PASS. Every capture has a rule.**

**FPR (lab):** 0 alerts on every benign trace for every rule, including the 8 benign-noise scenarios. These are lab traces, not dataset benign traffic, so a field FPR is not measured.

**Rule-380 threshold candidates (Step 5/6):**

| Distinct files in 60 s | smb-collection (5 files) | smb-files-benign (3 files) | Verdict |
|---|---|---|---|
| 2 | 1 alert | 1 FP | rejected |
| 3 | 1 alert | 1 FP | rejected |
| **4** | 1 alert | 0 | kept |
| 6 | 0 (miss) | 0 | rejected |

Two diagnostic runs check the tree exclusion:
- **IPC$:** an N=2 candidate gave 0 alerts on winreg-query, winreg-modify and batch-2 psexec, which read several pipe FileIds on IPC$.
- **SYSVOL:** an N=1 candidate, which fires on the first counted file, gave 1 alert on smb-files-benign but 0 on gpo-discovery (GPT.INI read on SYSVOL) and on samba-ad benign.pcap (hello.txt read on SYSVOL).

NETLOGON uses the same code path and was not exercised by a trace.

**Test commands (DGX):**
```bash
ssh dgx-spark-remote
. ~/experiments/attack-us26-b3/bin/env.sh; cd $B3/rulegen/mmt-G1
bash runtest.sh rules/380.smb_share_bulk_file_read.xml 380 $B3/traces/samba-ad/smb-collection.pcap
bash runtest.sh rules/381.caldera_sandcat_http_beacon.xml 381 $B3/traces/caldera-http/caldera-beacon.pcap
bash runtest.sh rules/382.winreg_remote_registry_write.xml 382 $B3/traces/samba-ad/winreg-modify.pcap lab-samba-ad/out/winreg-net-setvalue.pcap
bash runtest.sh rules/383.dcshadow_drsuapi_replica_add.xml 383 $B3/traces/samba-ad/dcshadow.pcap
bash runtest.sh rules/384.ldap_gpo_enumeration.xml 384 $B3/traces/samba-ad/gpo-discovery.pcap lab-samba-ad/out/gpo-objcat.pcap
bash profrun.sh      # --profiles rule-test on the lab out/ traces (pcapng + checksum-bad)
# each runtest.sh call was prefixed with EXTRA_BENIGN="$B3/traces/g3-faketls/*.pcap $B3/traces/g3-http-c2/*.pcap $B3/traces/g3-tls-c2/*.pcap $B3/traces/g3-xmrig-stratum/*.pcap"
# (rule 381 also got $B3/traces/g3-http-c2/caldera.pcap as a second attack)
# runtest.sh = mmt-test-rule --rule R --id N --attack A... --benign <the benign set listed above>
```
The logs are in `lab/mmt/G1/test-results/` (t*.log are the full runs, p*.log the profile runs).

## How the attack works and how the rule detects it

### Rule 380 — T1039 Data from Network Shared Drive (SMB bulk file read)

**Attack.** The adversary maps a file share with net use (\\\\server\\share). They then sweep it and copy the files of interest to the compromised host, with copy, robocopy or smbclient `recurse ON; mget *`. This stages the files for exfiltration. On the wire, one client opens and reads many different files from one server in a short time.

**Signal.** The signal is SMB2 over TCP, client to server: READ requests (command 8) for at least 4 distinct FileIds on one server within 60 s. Two kinds of READ are not counted:
- READs on trees connected to IPC$ (named-pipe RPC);
- READs on SYSVOL or NETLOGON trees (Group Policy and logon scripts).

The rule learns these trees from each TREE_CONNECT request path and the TreeId in the matching response. Distinctive: opening a document or copying one to three files reads one to three FileIds, while a share sweep reads many files in seconds. This is a threshold heuristic, not a signature.

**Rule logic.** It is one delay-0 COMPUTE event with an `em_` function that walks every SMB2 header (0xFE 'SMB', StructureSize 64) in the TCP payload:
- a TREE_CONNECT request to IPC$, SYSVOL or NETLOGON stores its MessageId;
- the successful response with that MessageId adds its TreeId to the connection's excluded set;
- each READ request outside excluded trees adds its FileId to a per-(client, server) set that resets after 60 s;
- the 4th distinct FileId raises one alert per window.

Event 2 adds the addresses. Thresholds can be set with MMT_SEC_SMB_COLLECT_FILES and MMT_SEC_SMB_COLLECT_SECS. Result: 1 alert on smb-collection (5 files). 0 alerts on smb-files-benign (3 files), smb-collection-benign, winreg-query and psexec (pipe reads), gpo-discovery and benign (SYSVOL) and the 8 benign-noise traces.

**Look-alikes.** A user who copies a folder of 4 or more files by hand, Explorer thumbnailing a folder, backup or sync agents and software deployment from a share all look the same. The rule does not tell them apart, so allow-list backup and deployment servers and accounts. Group Policy and logon-script reads on SYSVOL and NETLOGON, and RPC over IPC$, are excluded.

**Evasions.**
- Slow copying (fewer than 4 files per 60 s), or spreading the copy over several servers.
- SMB 3 encryption (transform header 0xFD 'SMB') hides the commands.
- SMB1 is not parsed.
- Copying from an administrative share such as C$ is still counted. A share renamed to look like SYSVOL is excluded.
- A hash collision in the fixed tables can reset a count.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1039/ — adversaries collect files from shared network drives (net use, copy) before exfiltration.
- Attack: https://www.samba.org/samba/docs/current/man-html/smbclient.1.html — recurse and mget copy every file matching a mask.
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/impacket/smb3structs.py — SMB2 header (Command, Flags, MessageID, TreeID), SMB2TreeConnect PathOffset/PathLength, SMB2Read FileID.
- Detection: https://attack.mitre.org/techniques/T1039/ — DET0410, AN1146: unusual copying of files from mounted SMB shares followed by large transfer.

**References.**
- ATT&CK: T1039 https://attack.mitre.org/techniques/T1039/ — Data from Network Shared Drive
- CAPEC: none found — searched: CAPEC STIX mapping for T1039 (pattern 639 Probe System Files is mapped but its page describes improperly protected application files, not share collection), capec.mitre.org
- CVE: none found — searched: attack.mitre.org T1039, cve.org (generic technique, no vulnerability)

### Rule 381 — T1087.002 Account Discovery: Domain Account via the Caldera Sandcat HTTP channel

**Attack.** The capture is Caldera with net. The Sandcat agent on a compromised Windows host beacons to the Caldera server over HTTP, by default to port 8888. It POSTs its profile to /beacon, receives the "net user /domain" ability as a tasking (base64 inside base64 JSON), runs it and posts the domain-account list back. The capture protocol is HTTP, so the rule targets the C2 channel that carries the discovery and its result, not net.exe's own SAMR or LDAP traffic.

**Signal.** The signal is HTTP over TCP, client to server: a request line `POST /beacon` (exact path) whose body starts with base64 of a JSON object. That is "eyJ", the base64 of `{"`, followed by base64 characters only. The body can be in the header segment or in the next client segment of the same connection within 5 s, because Go net/http writes the headers and the body separately (seen in the lab trace). Distinctive: `/beacon` is Sandcat's hard-coded API_BEACON path, and the body is base64.StdEncoding of the JSON profile (paw, platform, executors, group). Browsers and ordinary API clients do not POST raw base64 JSON to /beacon.

**Rule logic.** It is one delay-0 COMPUTE event with an `em_` function on `tcp.p_payload`:
- a segment that starts with `POST /beacon ` (or `?`) is checked for a base64-JSON body after the header block;
- when the header block ends the segment, the flow (addresses and ports) is remembered for 5 s, and the next client segment must start with the base64 JSON.

One alert per beacon, port independent; event 2 adds the addresses. Result:
- 5 alerts on caldera-beacon (frames 18, 32, 46, 60, 74).
- 0 on http-browse, the G2 http-delivery traces, the other G3 C2 traces and benign-noise.
- 2 alerts on the G3 writer group's Caldera reimplementation `g3-http-c2/caldera.pcap` (frames 6 and 40, the profile beacons). It misses frame 28, where that reimplementation POSTs base64 of raw CSV text, not of JSON, to /beacon. Real Sandcat wraps results in the JSON profile (api.go), so the miss follows the rule's design.

**Look-alikes.** An unrelated web application with a /beacon endpoint that receives base64 JSON could match. Analytics beacons usually send plain JSON or form data with a different path (navigator.sendBeacon has no fixed path). The default Sandcat User-Agent (Chrome/60) is not required, because it is a configurable flag and a real old browser string.

**Evasions.**
- Caldera's other contacts (HTTPS, DNS, TCP, websocket), which the rule does not see.
- TLS on the HTTP contact.
- A modified agent with another path or body encoding.
- The rule does not decode the tasking, so it flags every Sandcat beacon, not only the net user /domain one.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1087/002/ — net user /domain and net group /domain list domain accounts.
- Attack: https://raw.githubusercontent.com/mitre/sandcat/master/gocat/contact/api.go — API_BEACON = "/beacon"; the body is base64.StdEncoding of the JSON profile, and the response is base64.
- Attack: https://raw.githubusercontent.com/mitre/sandcat/master/gocat/sandcat.go — default HTTP C2 and User-Agent flag.
- Detection: none found — searched: attack.mitre.org T1087.002 (host-side analytics only), mitre/sandcat source

**References.**
- ATT&CK: T1087.002 https://attack.mitre.org/techniques/T1087/002/ — Account Discovery: Domain Account
- CAPEC: CAPEC-575 https://capec.mitre.org/data/definitions/575.html — Account Footprinting (names net user and dsquery)
- CVE: none found — searched: attack.mitre.org T1087.002, cve.org (no vulnerability involved)

### Rule 382 — T1112 Modify Registry (remote, MS-RRP WINREG write)

**Attack.** `reg add \\\\host\\HKLM\\...`, impacket reg.py add and remote-registry APIs open the Remote Registry interface (MS-RRP, \\pipe\\winreg) on the target over SMB. They then create keys or set values, for example a Run key for persistence or a setting that weakens defenses. The requests are DCE/RPC calls on the winreg pipe.

**Signal.** The signal is a DCE/RPC request PDU, client to server, inside an SMB2 WRITE or IOCTL on a named pipe (or directly over TCP). On a pipe FileId whose earlier bind named WINREG 338cd001-2244-31f1-aaaa-900038001003, the request uses that presentation context with a write opnum:
- 6 BaseRegCreateKey, 7 BaseRegDeleteKey, 8 BaseRegDeleteValue;
- 13 LoadKey, 18 ReplaceKey, 19 RestoreKey;
- 21 SetKeySecurity, 22 BaseRegSetValue, 35 DeleteKeyEx.

The uuid, context id and opnum stay in the clear header when the stub is sealed. Distinctive: remote registry writes are rare administrator actions, while remote reads (opnums 2, 9, 10, 15, 16, 17) are more common.

**Rule logic.** It is one delay-0 COMPUTE event with an `em_` function:
1. It walks every SMB2 request header in the segment and takes the RPC PDU at the WRITE DataOffset or the IOCTL InputOffset, keyed by the pipe FileId. With no SMB2 header in the segment, it scans for direct ncacn_ip_tcp PDUs.
2. A bind or alter_context that names WINREG stores the context id for (addresses, ports, FileId). A new bind on that channel that does not name WINREG clears it.
3. A first-fragment request on the stored context with a write opnum alerts, within 3600 s of the bind.

Keying on FileId and context id keeps other interfaces bound on the same SMB connection apart. The real trace binds SVCCTL first, and SVCCTL opnum 6 is QueryServiceStatus. Result:
- 2 alerts on winreg-modify: impacket, RPC in SMB2 WRITE, CreateKey f112 and SetValue f118.
- 2 alerts on winreg-net-setvalue: Samba net rpc registry, RPC in SMB2 IOCTL, CreateKey f56 and SetValue f108. Its LSARPC calls on another pipe of the same connection do not alert.
- 0 on winreg-query: OpenKey, EnumKey, EnumValue and QueryValue, plus SVCCTL opnum 6 on the same connection.

**Look-alikes.** Legitimate remote administration (regedit "Connect Network Registry", SCCM or GPO tooling that writes remote keys) alerts; allow-list admin hosts. Reads do not alert. winreg-query passes partly because the SVCCTL calls come before the WINREG bind, so the clear-on-rebind path itself is not exercised by a trace.

**Evasions.**
- Registry changes made locally through another channel: WMI StdRegProv over DCOM, PowerShell remoting, or a scheduled task.
- SMB 3 encryption.
- DCE/RPC big-endian or NDR64 data representation (drep is checked as little-endian).
- A bind that falls more than 3600 s before the write.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1112/ — reg may modify a remote system's registry through the Remote Registry service over SMB/RPC.
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/impacket/dcerpc/v5/rrp.py — MSRPC_UUID_RRP; BaseRegCreateKey opnum 6, DeleteKey 7, DeleteValue 8, SetValue 22.
- Attack: https://raw.githubusercontent.com/samba-team/samba/master/librpc/idl/winreg.idl — opnum table (LoadKey 0x0d, ReplaceKey 0x12, RestoreKey 0x13, SetKeySecurity 0x15, DeleteKeyEx 0x23).
- Attack: https://pubs.opengroup.org/onlinepubs/9629399/chap12.htm — connection-oriented PDU header: p_cont_id at offset 20, opnum at 22; bind presentation context list.
- Detection: https://attack.mitre.org/techniques/T1112/ — DET0280, AN0781: abnormal registry modifications targeting persistence, privilege-escalation and defense-evasion keys.

**References.**
- ATT&CK: T1112 https://attack.mitre.org/techniques/T1112/ — Modify Registry
- CAPEC: CAPEC-203 https://capec.mitre.org/data/definitions/203.html — Manipulate Registry Information
- CVE: none found — searched: attack.mitre.org T1112, cve.org (abuse of a legitimate interface)

### Rule 383 — T1207 Rogue Domain Controller (DCShadow DRSUAPI ReplicaAdd/AddEntry)

**Attack.** mimikatz lsadump::dcshadow makes the attacker host look like a domain controller.
1. It creates a server object and an nTDSDSA object in the Configuration partition, the nTDSDSA through IDL_DRSAddEntry.
2. It binds DRSUAPI on a real DC and calls IDL_DRSReplicaAdd, so the real DC replicates the attacker's forged changes (SID history, ACLs, credentials) from the rogue DC.
3. It removes the registration.

The changes arrive by replication and bypass ordinary change logging.

**Signal.** The signal is DCE/RPC over TCP (ncacn_ip_tcp after the endpoint mapper, or an SMB2 pipe), client to server. On a connection whose earlier bind named DRSUAPI e3514235-4b06-11d1-ab04-00c04fc2dcd2, a request on that presentation context uses opnum 5 (DRSReplicaAdd) or 17 (DRSAddEntry). The uuid, context id and opnum stay in the clear header when the stub is sealed (the lab trace uses NTLM). Distinctive: only domain controllers, DC promotion and replication-topology tools add replication partners or nTDSDSA objects. Clients use DsBind (0) and DsCrackNames (12), and DCSync uses GetNCChanges (3).

**Rule logic.** It uses the same channel-tracking `em_` function as rule 382, with the DRSUAPI uuid and the opnum set {5, 17}. One alert per first-fragment request; event 2 adds the addresses. Result: 1 alert on dcshadow (frame 56, DsReplicaAdd). 0 alerts on the DsBind connection in the same trace (frame 71), on batch-2 dcsync and dcsync-nopriv (opnum 3) and on all other benign traces. The lab's LDAP add of an nTDSDSA object was deliberately not used as a signal: mimikatz creates nTDSDSA through DRSAddEntry, and Samba rejected the LDAP add as system-only.

**Look-alikes.** A real DC promotion, `repadmin /add`, or AD Sites and Services adding a connection between real DCs sends the same calls; allow-list DC addresses. Ordinary DRSUAPI clients do not.

**Evasions.**
- DRSUAPI over SMB2 with SMB 3 encryption.
- A DCShadow variant that only reuses an existing DC registration and waits for the regular replication schedule instead of forcing ReplicaAdd. The replication then flows DC to rogue DC through GetNCChanges in the other direction, which this rule does not flag.
- Big-endian drep.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1207/ — DCShadow registers server and nTDSDSA objects in the Configuration partition and replicates changes.
- Attack: https://raw.githubusercontent.com/gentilkiwi/mimikatz/master/mimikatz/modules/lsadump/kuhl_m_lsadump_dc.c — register_NTDSA via IDL_DRSAddEntry; IDL_DRSReplicaAdd forces the push.
- Attack: https://raw.githubusercontent.com/samba-team/samba/master/librpc/idl/drsuapi.idl — Function 0x05 DsReplicaAdd, Function 0x11 DsAddEntry.
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/impacket/dcerpc/v5/drsuapi.py — MSRPC_UUID_DRSUAPI e3514235-4b06-11d1-ab04-00c04fc2dcd2.
- Detection: https://attack.mitre.org/techniques/T1207/ — DET0276: correlate nTDSDSA and server object creation with replication from unexpected hosts.

**References.**
- ATT&CK: T1207 https://attack.mitre.org/techniques/T1207/ — Rogue Domain Controller
- CAPEC: none found — searched: CAPEC STIX bundle mapping for T1207 (no pattern mapped)
- CVE: none found — searched: attack.mitre.org T1207, cve.org (abuse of replication by design)

### Rule 384 — T1615 Group Policy Discovery (LDAP enumeration of groupPolicyContainer)

**Attack.** PowerShell Get-GPO -All (the capture's tool), PowerView Get-DomainGPO or similar tooling searches Active Directory over LDAP for every groupPolicyContainer object. The search returns each GPO's name, flags and gPCFileSysPath. The tool then reads the GPO files (GPT.INI, policy templates) from \\\\domain\\SYSVOL\\domain\\Policies to learn security settings and attack paths. The capture's protocol column says TCP. I assume cleartext LDAP on TCP 389/3268 (simple or unsealed bind), as in the lab.

**Signal.** The signal is LDAP over TCP to port 389 or 3268, client to server: a SearchRequest with scope singleLevel or wholeSubtree. Its filter holds the equality assertion objectClass=groupPolicyContainer or objectCategory=groupPolicyContainer, BER-encoded as an OCTET STRING attribute then an OCTET STRING value, matched case-insensitively. Distinctive: it enumerates all GPOs. Reading one known GPO by DN is a base-scope search, which the rule ignores. User and application LDAP traffic does not search for GPO containers. The SYSVOL GPT.INI read was not used as a signal, because every domain member does it at each Group Policy refresh.

**Rule logic.** It is one delay-0 COMPUTE event on dest port 389 or 3268. An `em_` function walks each LDAPMessage in the segment: SEQUENCE, messageID, then [APPLICATION 3] SearchRequest. It skips baseObject, requires scope (ENUMERATED) other than 0, then scans the rest of the request for the assertion. One alert per segment; event 2 adds the addresses. Result:
- 1 alert on gpo-discovery (objectClass form, base CN=Policies, subtree);
- 1 alert on gpo-objcat (objectCategory form, from the domain root);
- 0 alerts on gpo-base-benign (base-scope reads, one of them with the same objectClass filter), samba-ad benign, batch-2 trust-discovery and benign-noise.

**Look-alikes.** The Group Policy Management Console, RSAT Get-GPO run by real administrators and AD audit tools send the same search; allow-list admin hosts. Group Policy processing on domain members reads known GPO DNs, which the rule ignores. That claim is backed by the base-scope look-alike benign, not by a captured Windows client.

**Evasions.**
- Signed and sealed LDAP (SASL GSS-SPNEGO or Kerberos sealing, the Windows ADSI default) and LDAPS on 636/3269 hide the filter. This is the main limit: a PowerShell Get-GPO capture from a Windows host may well be sealed.
- Filters written as objectCategory=CN=Group-Policy-Container,... (full DN), or a substring or presence filter (gPCFileSysPath=*).
- LDAP on a non-standard port.
- A search split across TCP segments where the assertion falls into a later segment.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1615/ — gpresult and Get-DomainGPO gather Group Policy settings; GPOs live under SYSVOL Policies.
- Attack: https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1 — Get-DomainGPO uses the LDAP filter (objectCategory=groupPolicyContainer).
- Attack: https://www.rfc-editor.org/rfc/rfc4511.txt — SearchRequest baseObject, scope, Filter equalityMatch AttributeValueAssertion.
- Detection: https://attack.mitre.org/techniques/T1615/ — DET0055, AN0152: abnormal LDAP queries targeting groupPolicyContainer objects.

**References.**
- ATT&CK: T1615 https://attack.mitre.org/techniques/T1615/ — Group Policy Discovery
- CAPEC: none found — searched: CAPEC STIX mapping for T1615 (pattern 576 Group Permission Footprinting is mapped but its page describes user-group permission listing, not Group Policy), capec.mitre.org
- CVE: none found — searched: attack.mitre.org T1615, cve.org (no vulnerability)

## No-rule captures

None. Every G1 capture has a rule. Rule 381 detects the Caldera HTTP channel rather than the discovery command, and that assumption is stated in its comment.

## DPI gap and workaround (all five rules)

MMT-DPI 1.10.3 has no SMB2 dissector with fields (`smb` is SMB1 only: `smb.command` and similar), no DCE/RPC fields (uuid, opnum, context id), no WINREG or DRSUAPI protocols, no LDAP fields (only `p_payload`, extracted 0 times on gpo-discovery), and no `http.data` body on these traces. Rules 380, 382, 383 and 384 therefore parse `tcp.p_payload` by hand (381 does too, for the HTTP body), which is a WORKAROUND and caps them at PARTIAL. Requested DPI attributes (note only; no issue opened, the run is unattended):
- `smb2.command`, `smb2.tree_id`, `smb2.file_id`, `smb2.message_id`, `smb2.tree_path`;
- `dcerpc.ptype`, `dcerpc.if_uuid` (from the bind), `dcerpc.ctx_id`, `dcerpc.opnum`, carried over SMB2 pipes too;
- `ldap.op`, `ldap.search.scope`, `ldap.search.base`, `ldap.search.filter`.

## Deviations

- **Skill steps not run:**
  - repo sync, Step 7 (`check/` integration with add_check.sh and regression.sh) and Step 9 (PR), because the brief forbids every git command and the orchestrator commits;
  - `--valgrind`, because the shim wraps the docker client, so memory cleanliness is UNTESTED;
  - existing-rule comparison (Step 6.5): the only close existing rules are the batch-2 G3 DCE/RPC rules 360 and 369 (other interfaces and opnums) and 367 (another LDAP filter). Their logic was reused, not re-run.
- **Design questions answered unattended** (thresholds, opnum sets, scope rule, CAPEC choices) are recorded in each rule's Thresholds line and in this report.
- **Extra traces:** `smb-files-benign`, `gpo-objcat`, `gpo-base-benign` and `winreg-net-setvalue` come from my own copy of the samba-ad lab, which differs only in its compose project name, its container labels and three added `run.sh` modes. They are real tools, not crafted. My lab containers carried the label `attack-us26-b3-mmt-g1`, at most 3 at a time. The `mmt-test-rule` shim and the tshark tool runs use their own containers: `--rm`, the shim's own label, and `attack-us26-b3-mmt-g1` on my tshark runs. When I finished, the lab was torn down and the two images it built were removed (`cyberlab down --images`). The lab copy stays in the DGX work dir, so the run can be repeated.
- **Rule 380** is a threshold heuristic, and its only boundary benign is my 3-file trace. N=4 sits between 3 (benign) and 5 (attack), so expect false positives on folder copies in real networks.
- **Untested paths:**
  - Rule 382's clear-on-rebind path is untested by a trace. FileId separation is shown only where the other interface (SVCCTL, LSARPC) is used before or on another pipe. The IOCTL path is now tested with real Samba net.
  - Rule 383's opnum 17 (DRSAddEntry) and SMB2-pipe path are untested.
  - Rule 384's sealed-LDAP blind spot cannot be tested with a cleartext lab.

## Files

- Rules: `examples/2026-12-06-attack-us26-batch3/mmt-rules/380.smb_share_bulk_file_read.xml`, `381.caldera_sandcat_http_beacon.xml`, `382.winreg_remote_registry_write.xml`, `383.dcshadow_drsuapi_replica_add.xml` and `384.ldap_gpo_enumeration.xml`.
- Lab and evidence: `examples/2026-12-06-attack-us26-batch3/lab/mmt/G1/`:
  - `pcap/`: the 4 extra traces with SHA256SUMS, provenance, `verify.json` and docs;
  - `lab-samba-ad-mmt-g1/`: compose, expect and `run.sh`;
  - `test-results/`: full and profile test logs;
  - the fetch_intel ATT&CK and CAPEC page copies were removed from the bundle (`intel-not-committed.md`);
  - `runtest.sh` and `profrun.sh`.
