# Snort 3 and Suricata 7 engine limits seen in US26, with tested fallbacks (#134): PARTIAL

Snort 3.7.3.0 and Suricata 7.0.17 limits that writers met in US26 batches 2 and 3, measured again on the batch-3 lab traces on the DGX (arm64), and the fallback rules the writers used, copied with local sids and tested with `test_rule.sh`. The excerpts in `skills/snort-rule-generator/references/feasibility.md`, `skills/suricata-rule-generator/references/feasibility.md` and the two converters' mapping notes are kept identical to these rule files by `check_doc_snippets.py`. PARTIAL: the Suricata "fixed pipe list" limit named in #134 was not reproduced (the `winreg` pipe parses), and no other pipe was tested.

## Environment

- DGX Spark (aarch64), Docker; `snort.sh info`: `snort-rule-generator/snort:3.7.3.0 7a0cabd7a93c 3.7.3.0`; `suricata.sh info`: `jasonish/suricata:7.0.17@sha256:6f915ca6… 0b51818c4e0a 7.0.17`.
- Traces: exact-name copies of the US26 batch-3 lab traces with their cyberlab provenance and `verify.json`: `samba-ad/` (a real Samba 4.19.5 AD DC; impacket 0.12.0 `winreg-modify` and `winreg-query`, the DCShadow reimplementation `dcshadow`, `benign`), `caldera-http/` (`caldera-beacon`, `http-browse`) and `g3-faketls/attack.pcap` (v3). Their sources are in the batch-3 bundle (`lab/shared/G1`, `lab/shared/G3`); no trace is committed here.
- `evidence/run.sh` is the script that ran, with the skills' wrappers from this branch (every container labelled `us26-improve-skills=1`, at most 4 at once); `evidence/results.txt` is its whole output. `evidence/limits/` holds the probe rules (not detection rules).

## Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Snort 1096010 (helper 1096011) | `test_rule.sh` T1 | lint 2 rules; winreg-modify 1 alert; winreg-query, benign, dcshadow 0 | PASS |
| Snort 1096015 (helper 1096016) | `test_rule.sh` T2 | lint 2 rules; dcshadow 1 alert; benign, winreg-modify, winreg-query 0 | PASS |
| Suricata 1097005 (helper 1097006) | `test_rule.sh` T3 | lint 2 rules; dcshadow 1 alert; benign, winreg-modify, winreg-query 0 | PASS |
| Suricata 1097003 (helper 1097008) | `test_rule.sh` T4 | lint 2 rules; caldera-beacon 1 alert; http-browse 0 | PASS |
| Several sids in one file (#133) | `test_rule.sh --sid 1092402,1092403` on the batch-3 Suricata file (M1, M2) | 5 and 1 alerts on caldera-beacon, 0 on two benign traces; a scoped trace prints NOTE for the other sid | PASS |
| Excerpts | `check_doc_snippets.py --doc` on the four docs | every excerpt verbatim | PASS |

## Measured limits

| # | Engine | Probe (`evidence/limits/`) | Trace | Result |
|---|---|---|---|---|
| L1 | Snort | `dce_iface:uuid <winreg>` (+ `dce_opnum:"22"`), with and without `service:netbios-ssn` | winreg-modify | iface alone with the service: 2 alerts; with `dce_opnum:"22"`: 0; without a service: lint warns `has no service with dce_iface`, 0 |
| L2 | Snort | `dce_opnum:"6,22"`, `dce_opnum:"6-8"` | — | the list fails lint (`invalid argument dce_opnum: = "6,22"`); the range loads |
| L3 | Snort | `dce_iface:uuid <drsuapi>` (+ `dce_opnum:"5"`, `service:dcerpc`) | dcshadow | 0 in every form; `probe dce_tcp`: `binds=3 requests=3 auth3s=2` |
| L4 | Snort | raw `content:"\|17 03 03 03 43\|"` to_client | FakeTLS attack | 1 alert: raw bytes after the handshake stay visible |
| L5 | Snort | `snort.sh buffers 'cert\|ssl\|tls'` | — | no buffer; the `ssl` module only counts certificates |
| L6 | Suricata | `dcerpc.iface:<drsuapi>; dcerpc.opnum:5` in `alert dcerpc` and `alert tcp` | dcshadow | 0 and 0; eve `dcerpc`: 3 BIND, 1 REQUEST (opnum 3), no opnum 5 |
| L7 | Suricata | `alert smb` + `dcerpc.iface:<winreg>; dcerpc.opnum:22` | winreg-modify | 1 alert: the keywords work on the `winreg` pipe |
| L8 | Suricata | `http.uri` with a to_client `file.data` in one rule | — | lint: `mixes keywords with conflicting directions` |
| L9 | Suricata | raw `content:"\|17 03 03 03 43\|"` to_client | FakeTLS attack | 0 alerts (Snort 1 on the same trace): raw inspection stops after the TLS handshake |

## Uncertainty

- "Suricata parses DCE/RPC in SMB only for a fixed pipe list" (#134) was not reproduced: on `winreg` the keywords match (L7); no trace with another pipe was tested. The docs say so and tell the writer to probe first.
- Why Snort's `dce_opnum` misses the authenticated SMB request while `dce_iface` matches, and why `dce_iface` misses the sealed TCP session, was not traced into the Snort source: the docs state what was measured, not the cause.
- The fallback rules are the batch-3 writers' rules with new sids and flowbit names; they were not re-reviewed beyond these tests and keep the batch-3 look-alikes and evasions below.

## Decision

No approval needed. The rules are documentation excerpts, not proposed for merge into a ruleset.

## How the attack works and how the rule detects it

### Rule 1096010 (helper 1096011) — T1112 Modify Registry: Snort fallback for authenticated DCE/RPC over SMB

**Attack.** With admin credentials the adversary runs `reg add` against a remote host, or impacket reg.py: over SMB it opens the `\pipe\winreg` named pipe, binds MS-RRP (338cd001-2244-31f1-aaaa-900038001003), opens HKLM, creates a key (BaseRegCreateKey) and sets a value (BaseRegSetValue), for persistence or defence evasion. The lab trace is real: impacket 0.12.0 against Samba AD.

**Signal.** DCE/RPC request PDU, client to server, inside SMB2, on a TCP connection whose earlier bind named MS-RRP (WINREG), with opnum 22 (BaseRegSetValue). The opnum stays in the clear header even when the stub is sealed. Distinctive because remote registry reads use only open, query and enumerate opnums.

**Rule logic.** Helper 1096011 sets flowbit `srg134.winreg_bound` with `flowbits:noalert` on a bind or alter_context (packet type 11 to 14) carrying the UUID after `|FE|SMB`; 1096010 checks `flowbits:isset`, the request header bytes, the first-fragment flag, little-endian drep and opnum 22 in pkt_data, because Snort 3.7.3.0's `dce_iface` matched this session but `dce_opnum:"22"` did not (evidence/results.txt, L1). `test_rule.sh`: 1 alert on winreg-modify, 0 on winreg-query, benign and dcshadow.

**Look-alikes.** Legitimate remote administration that writes the registry (SCCM, GPO tooling, admin scripts) alerts and is not told apart. Remote reads (winreg-query) are silent. The flowbit is per TCP connection, so opnum 22 of another interface bound later on the same connection could fire.

**Evasions.** SMB 3 encryption, big-endian drep, a PDU that does not start the SMB2 write, WMI StdRegProv over DCOM, PowerShell remoting, or a remote task running reg.exe locally. The other write opnums (6, 7, 8) are not covered.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1112/ — reg can modify a remote registry through the Remote Registry service over SMB and RPC.
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/impacket/dcerpc/v5/rrp.py — MS-RRP UUID and opnums CreateKey 6, DeleteKey 7, DeleteValue 8, SetValue 22.
- Detection: https://car.mitre.org/analytics/CAR-2014-11-005/ — flows to port 445 on the WINREG pipe whose function is Create or SetValue.

**References.**
- ATT&CK: T1112 https://attack.mitre.org/techniques/T1112/ — Modify Registry
- CAPEC: CAPEC-203 https://capec.mitre.org/data/definitions/203.html — Manipulate Registry Information
- CVE: none found — searched: attack.mitre.org T1112, cve.org (credentialed use of a legitimate interface)

### Rules 1096015 (helper 1096016) and 1097005 (helper 1097006) — T1207 Rogue Domain Controller: Snort and Suricata fallback for sealed DCE/RPC over TCP

**Attack.** mimikatz `lsadump::dcshadow`, with Domain Admin rights, registers the attacker host as a domain controller (server and nTDSDSA objects, the nTDSDSA through IDL_DRSAddEntry), then binds DRSUAPI on a real DC and calls IDL_DRSReplicaAdd so the DC pulls forged changes from the rogue DC, and finally unregisters. The lab trace is a reimplementation: the DRSUAPI bind and a raw DRSReplicaAdd against a real Samba DC, not mimikatz itself.

**Signal.** DCE/RPC over TCP on the port the endpoint mapper returned, client to server: a bind or alter_context naming DRSUAPI e3514235-4b06-11d1-ab04-00c04fc2dcd2, then a request with opnum 5 (DRSReplicaAdd). The opnum is in the clear header though the stub is sealed. Distinctive because only domain controllers add replication partners; DCSync uses opnum 3.

**Rule logic.** Snort: helper 1096016 sets flowbit `srg134.drsuapi_bound` (`flowbits:noalert`) on a bind or alter_context (packet type 11 to 14, so the endpoint-mapper tower does not set it) carrying the UUID; 1096015 checks `flowbits:isset`, the request header, first fragment, little-endian drep and opnum 5 at offset 22, because `dce_iface` gave 0 alerts on this session with or without `dce_opnum` (L3). Suricata: helper 1097006 sets `srg134.drsuapi` (noalert) on the bind; 1097005 matches the same header bytes in raw TCP, because the Suricata 7.0.17 dcerpc parser logs no opnum-5 request after AUTH3 (L6). `test_rule.sh`: 1 alert each on dcshadow, 0 on benign, winreg-modify and winreg-query.

**Look-alikes.** DC promotion, `repadmin /add` and KCC topology changes between real DCs send the same call; the rules do not know which hosts are DCs, so allow-list DC addresses.

**Evasions.** Waiting for regular replication instead of forcing ReplicaAdd, big-endian drep, fragmented PDUs and DRSUAPI over an SMB pipe. Opnum 17 (DRSAddEntry) is not covered.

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

### Rule 1097003 (helper 1097008) — T1087.002 Account Discovery: Suricata request-and-response pattern

**Attack.** A Caldera Sandcat agent on a compromised Windows host beacons over HTTP (POST /beacon with a base64 JSON profile); the C2 server answers with base64 JSON instructions, here the tasking "net user /domain", and the agent returns the domain account list (ATT&CK T1087.002 over a C2 channel). The lab trace is a reimplementation of the Sandcat HTTP contract.

**Signal.** HTTP, server to client: the response to a POST /beacon whose body base64-decodes to JSON with an instruction "command" running net user or net group (plaintext or base64). Distinctive because /beacon with a base64 JSON instruction body is Caldera's fixed contact contract; no browser or ordinary API receives it.

**Rule logic.** Helper 1097008 (`flowbits:noalert`, to_server) sets `srg134.caldera` on `http.method` POST and `http.uri` "/beacon" (`bsize:7`); 1097003 (to_client) tests `flowbits:isset`, then `file.data` starting with "eyJ", `base64_decode`/`base64_data` and a pcre for the command. One rule cannot hold both, because Suricata 7.0.17 rejects `http.uri` with a to_client `file.data` ("mixes keywords with conflicting directions", L8). `test_rule.sh`: 1 alert on caldera-beacon, 0 on http-browse.

**Look-alikes.** An application that serves base64 JSON to a client that posted to a path named exactly /beacon, with a "command" key naming net user, is unlikely outside Caldera; analytics beacons use other paths and bodies.

**Evasions.** Caldera's HTTPS contact, a renamed endpoint in a custom build, other contacts (DNS, websocket), or a tasking that runs the enumeration under another command name.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1087/002/ — Account Discovery: Domain Account (net user /domain).
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/contact/api.go — API_BEACON "/beacon" and the base64 profile body.
- Detection: https://raw.githubusercontent.com/mitre/caldera/master/app/contacts/contact_http.py — the server's POST /beacon handler answers with the JSON instructions.

**References.**
- ATT&CK: T1087.002 https://attack.mitre.org/techniques/T1087/002/ — Account Discovery: Domain Account
- CAPEC: CAPEC-575 https://capec.mitre.org/data/definitions/575.html — Account Footprinting
- CVE: none found — searched: attack.mitre.org T1087.002, cve.org (use of a C2 framework, no vulnerability)
