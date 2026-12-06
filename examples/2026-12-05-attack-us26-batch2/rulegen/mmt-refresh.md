# MMT batch-2 rules: Linux-only evidence refresh (issue #91, PR #130)

- **Date:** 2026-12-06
- **Engine:** `attack-us26-b2/mmt:1.2.20` (image sha256:614da58b8547…), printed as "MMT-Security version 1.2.20 (a78a4fd - Dec  5 2026 19:57:00) using DPI version 1.10.3 (6a0afb46)". It runs on the DGX (arm64, Ubuntu 24.04, Docker 29.2.1) through the MMT shim `~/experiments/attack-us26-b2/bin/mmt-sec`. MMT never ran on the Mac.
- **Gate:** the mmt-rule-generator skill's `scripts/test_rule.sh` (Step 6). It runs sanity, compile with `-Werror`, lint, rule_info and runtime checks, then checks that each attack trace gives at least 1 alert and each benign trace gives 0. `--profiles rule-test` also runs cyberlab's `checksum-bad` and `pcapng` copies. MMT has no checksum switch, so the Snort/Suricata "checksum mode none" setting has no MMT equivalent. Each checksum-bad copy is run once and its verdict is compared with the original (skill rule).
- **Not run:** `--valgrind`. The shim cannot wrap docker with valgrind, so the memory check is UNTESTED, as it was in the batch-2 runs.
- **Traces:** the 23 real-protocol cyberlab traces of `lab/shared/` (MANIFEST.tsv and SHA256SUMS). They are on the DGX under `~/experiments/attack-us26-b2/refresh/traces/<lab>/<mode>.pcap`, and the profiled copies are under `refresh/labs/<lab>/out/`. Every sha256 was re-checked against MANIFEST.tsv before the runs. Built with cyberlab v1.8.0 @123cef8.
- **Era and tool versions:**
  - impacket **0.12.0** (released 2024-05), used for the client tools and the rogue smbserver.
  - Samba **4.19.5** (Ubuntu 24.04 package), used for the AD DC, smbd and smbclient.
  - Both are inside the US26 capture era (2024-01 .. 2026-05).
  - `loic` and `benign-noise` are cyberlab's built-in templates, a clean-room reimplementation and a benign library.
- **Fairness:** tuning used lab traces only. No US26 dataset pcap and no CSE-CIC-IDS2018 benign subset was used, opened or replayed.

## Result

- **Real attack traffic:** every targeted technique is detected by its batch-2 MMT rule, after two minimal revisions. The two exceptions are not bugs:
  - The random-challenge contrast for T1187 is not detected, as designed.
  - Rule 320, the rate rule, does not fire on the paced LOIC reimplementation.
- **Benign traffic:** all 40 batch-2 MMT rules gave **0 alerts** on the three lab benign traces and on all 8 default benign-set scenarios.
- **Revised rules:**
  - **361:** it missed the real qwinsta trace. Samba refuses the pipe, so no DCE/RPC bind is ever sent.
  - **362:** it missed the real fixed-challenge traces. The challenge on the wire is 1122334455667788, not 41×8.
  - Both keep their property_id and file name, and both pass the full re-test with `RESULT PASS`.
- No other rule was changed.

## Targeted re-test on real protocol traffic

Counts come from `test_rule.sh`. I confirmed which frame raised each alert by keeping the alert CSV (`--keep`) and comparing it with tshark (`retest-mmt/inspect/tshark-markers.txt`).

| Technique | Rule | Trace | Alerts | Verdict |
|---|---|---|---|---|
| T1003.006 DCSync | 360 dcsync_drsuapi_getncchanges | samba-ad/dcsync | 1 | PASS. The alert is frame 117, IDL_DRSGetNCChanges opnum 3 on the DRSUAPI connection to TCP 49153. That connection is sealed (auth level 6, packet privacy); the opnum is read from the cleartext PDU header. The two EPM `ept_map` requests (also opnum 3, to TCP 135) correctly do not alert: no DRSUAPI bind came before them on their connection. |
| T1003.006 | 360 | samba-ad/dcsync-nopriv | 0 | Informational. Only the integrity-level DRSUAPI bind and DsBind (opnum 0) are on the wire. Samba refuses unsealed replication, so no opnum 3 exists to detect. |
| T1003.006 | 360 | samba-ad/benign | 0 | PASS |
| T1033 qwinsta | 361 rev 1 | samba-ad/qwinsta | **0** | **MISS** (see Revisions) |
| T1033 qwinsta | 361 rev 2 | samba-ad/qwinsta | 1 | PASS. The alert is frame 35, the SMB2 CREATE of `LSM_API_service`; Samba answers 0xc0000034. |
| T1033 | 361 rev 1 / rev 2 | samba-ad/benign | 0 / 0 | PASS |
| T1569.002 PsExec | 368 psexec_psexesvc_smb | samba-ad/psexec | 3 | PASS. Frame 49 is RCreateServiceW with the PSEXESVC name; frames 121 and 159 are ROpenServiceW("PSEXESVC"). |
| T1569.002 SVCCTL | 369 svcctl_remote_create_service | samba-ad/psexec | 2 | PASS. Frames 49 and 85 are the two RCreateServiceW requests (**opnum 12**). ROpenSCManagerW (opnum 15) and ROpenServiceW (opnum 16) correctly do not alert. The shared README calls opnum 15 RCreateServiceW, but in MS-SCMR 15 is ROpenSCManagerW and 12 is RCreateServiceW; the trace agrees. (Fixed 2026-12-06 in the shared README, MANIFEST and samba-ad lab files; samba-ad expect.json now checks opnum 12.) |
| T1569.002 | 368 / 369 | samba-ad/benign | 0 / 0 | PASS |
| T1482 trust discovery | 367 ldap_trusted_domain_query | samba-ad/trust-discovery | 1 | PASS. The alert is frame 27, the cleartext simple-bind search with equalityMatch objectClass = trustedDomain (TCP 55428 to 389). The SASL GSSAPI sign+seal search (TCP 55432, frames 74-76, SASL buffers) gives 0: its filter is encrypted, which is the evasion already listed in the rule. The impacket GetADUsers search gives 0. |
| T1482 | 367 | samba-ad/benign | 0 | PASS |
| T1187 forced auth | 362 rev 1 | forced-auth/fixed-challenge (SMB2) | **0** | **MISS** (see Revisions) |
| T1187 | 362 rev 1 | forced-auth/fixed-challenge-smb1 | **0** | **MISS** |
| T1187 | 362 rev 2 | forced-auth/fixed-challenge (SMB2) | 1 | PASS. Frame 21 carries NTLMSSP CHALLENGE 1122334455667788. |
| T1187 | 362 rev 2 | forced-auth/fixed-challenge-smb1 | 1 | PASS. Frame 20 is the SMB1 session-setup NTLMSSP CHALLENGE. |
| T1187 | 362 rev 1 / rev 2 | forced-auth/random-challenge | 0 / 0 | Expected miss, reported. The challenge is random (88ada68bcca3936b in this run), so a fixed-value rule cannot see it. Current Responder defaults to `Challenge = Random`, so this variant is a known coverage gap of 362, not a defect. |
| T1187 | 362 rev 1 / rev 2 | forced-auth/benign (real Samba smbd) | 0 / 0 | PASS |
| T1498.001 UDP1/UDP2 (LOIC) | 321 loic_udp_message | loic/udp | 200 | PASS: one alert per datagram. The payload carries "U dun goofed". |
| T1498.001 | 320 udp_flood | loic/udp | 0 | Not detected, not revised. The trace holds 200 datagrams in 2.05 s, about 100 per second to 198.51.100.2:80, against a threshold of 300 per second per bucket. The lab reimplementation paces its sends, while the real LOIC sends unthrottled. Lowering the threshold would tune 320 to a generator artifact. 321 covers the LOIC captures (UDP1/UDP2), as in the batch-2 notes. |
| T1498.001 | 320 / 321 | loic/benign | 0 / 0 | PASS |
| (record only) | all 40 rules | loic/tcp | 0 | No batch-2 MMT rule fires. The connections are full handshakes about 30 ms apart, well below 325's 200 option-less SYNs per second. LOIC's TCP mode is covered by no LOIC-specific MMT rule. |
| (record only) | all 40 rules | loic/http | 0 | No rule fires. The trace has 120 GET `/?id=Low_Orbit_Ion_Cannon&seq=N` requests with UA `LOIC/1.0` over 3.67 s, about 33 per second, below 332's 80 per second. 321 is UDP-only. |
| (record only) | all 40 rules | samba-ad/share-removal | 0 | No dedicated batch-2 rule (T1070.005 is on the batch-2 no-signal list). |

## Cross-check: every batch-2 MMT rule on all 15 lab (non-benign-noise) traces

Every rule was run on every new trace (`matrix.sh`; logs in `retest-mmt/matrix/`). Only the intended rule fired on each attack trace, and no rule fired on samba-ad/benign, forced-auth/benign or loic/benign.

| Rule | Alerts on the 15 lab traces (non-zero only) |
|---|---|
| 320.udp_flood | 0 on all 15 |
| 321.loic_udp_message | loic/udp: 200 |
| 322.dns_reflection_query_flood | 0 on all 15 |
| 323.fraggle_chargen_broadcast | 0 on all 15 |
| 324.smurf_icmp_broadcast | 0 on all 15 |
| 325.syn_flood | 0 on all 15 |
| 326.land_attack | 0 on all 15 |
| 327.slowhttptest_referer | 0 on all 15 |
| 328.slowloris_drip_header | 0 on all 15 |
| 329.dhcp_starvation | 0 on all 15 |
| 330.synack_reflection_flood | 0 on all 15 |
| 332.http_request_flood | 0 on all 15 |
| 340.ftp_caldera_exfil_stor | 0 on all 15 |
| 341.icmp_echo_exfil_payload | 0 on all 15 |
| 342.dnscat2_tag_query | 0 on all 15 |
| 343.dns_hex_tunnel_queries | 0 on all 15 |
| 345.port_knock_then_connect | 0 on all 15 |
| 346.teamviewer_tcp | 0 on all 15 |
| 347.teamviewer_udp | 0 on all 15 |
| 348.teamviewer_dns_lookup | 0 on all 15 |
| 349.dhcp_starvation | 0 on all 15 |
| 350.dhcp_rogue_server | 0 on all 15 |
| 351.dnschef_spoofed_answer | 0 on all 15 |
| 352.ssh_non_standard_port | 0 on all 15 |
| 353.nmap_probe_strings | 0 on all 15 |
| 354.vuln_scan_port_discovery | 0 on all 15 |
| 355.http_404_burst | 0 on all 15 |
| 356.gobuster_user_agent | 0 on all 15 |
| 360.dcsync_drsuapi_getncchanges | samba-ad/dcsync: 1 |
| 361.remote_session_enum_tsts | 0 on all 15 (rev 1); rev 2: samba-ad/qwinsta: 1, 0 elsewhere |
| 362.ntlm_capture_server_fixed_challenge | 0 on all 15 (rev 1); rev 2: forced-auth/fixed-challenge: 1; forced-auth/fixed-challenge-smb1: 1, 0 elsewhere |
| 363.wget_executable_download | 0 on all 15 |
| 364.vsftpd_234_backdoor_user | 0 on all 15 |
| 365.proftpd_modcopy_site_cpfr_cpto | 0 on all 15 |
| 366.smb1_eternalblue_nttrans_trans2_secondary | 0 on all 15 |
| 367.ldap_trusted_domain_query | samba-ad/trust-discovery: 1 |
| 368.psexec_psexesvc_smb | samba-ad/psexec: 3 |
| 369.svcctl_remote_create_service | samba-ad/psexec: 2 |
| 370.hydra_http_user_agent | 0 on all 15 |
| 371.http_login_bruteforce_distinct_passwords | 0 on all 15 |

## Default benign set (cyberlab benign-noise, 8 scenarios)

**Exclusion rules:**
- Attached or excluded is decided by each rule's class, using the table in `skills/mmt-rule-generator/references/lab-traffic.md` (Default benign set).
- An excluded pair is informational, shown as "(excl.)" below. Its count is still listed.
- `tls-retry-reset-nat` has no row in that table, so it is **attached to every rule**.

**Excluded pairs:**
- win-keepalive: 327, 328 (slow HTTP, slowloris)
- tls-retry-reset: 353, 354 (port-scan class)
- browser-cdn-burst: 325, 332, 355 (floods and connection or request rates)
- dns: 322, 342, 343, 348, 351
- smb: 361, 362, 366, 368, 369
- internet-scan: 345, 353, 354 (scans and port sweeps)
- rdp: no rule excluded

**Caveat:** the classification was written down after the matrix had run, not before as the skill asks. It cannot have been influenced by the results, because every count is 0 whether attached or excluded.

**Result:** 320 rule-scenario pairs, **0 alerts in every cell**. Every included pair passes, and every excluded pair is also 0.

| Rule | win-keepalive | tls-retry-reset | browser-cdn-burst | dns | rdp | smb | internet-scan | tls-retry-reset-nat | Gate |
|---|---|---|---|---|---|---|---|---|---|
| 320 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 321 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 322 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | PASS |
| 323 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 324 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 325 | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | 0 | PASS |
| 326 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 327 | 0 (excl.) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 328 | 0 (excl.) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 329 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 330 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 332 | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | 0 | PASS |
| 340 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 341 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 342 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | PASS |
| 343 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | PASS |
| 345 | 0 | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | PASS |
| 346 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 347 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 348 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | PASS |
| 349 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 350 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 351 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | PASS |
| 352 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 353 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | PASS |
| 354 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | PASS |
| 355 | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | 0 | PASS |
| 356 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 360 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 361 (rev 2) | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | PASS |
| 362 (rev 2) | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | PASS |
| 363 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 364 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 365 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 366 | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | PASS |
| 367 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 368 | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | PASS |
| 369 | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | PASS |
| 370 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |
| 371 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | PASS |

## Revisions

### 361 remote_session_enum_tsts: rev 1 → rev 2

- **Why:** on the real trace (impacket 0.12.0 `tstool qwinsta` against Samba 4.19.5), the client opens `\pipe\LSM_API_service` with an SMB2 CREATE (frame 35). Samba has no TermSrv and answers STATUS_OBJECT_NAME_NOT_FOUND (frame 37), so **no DCE/RPC bind is ever sent**. Rev 1 keyed only on the bind and gave 0 alerts.
- **Before:**
  ```
  boolean_expression="((tcp.payload_len > 0)&&(#em_tsts_bind(...) == 1))"
  ```
- **After:**
  ```
  ((tcp.payload_len > 0)&&((#em_tsts_bind(...) == 1)||(((tcp.dest_port == 445)||(tcp.dest_port == 139))&&(#em_tsts_pipe(...) == 1))))
  ```
  The new `em_tsts_pipe` reads an SMB1/SMB2 message (it checks the NetBIOS header, then the 0xff or 0xfe 'SMB' magic, as in rule 368). It matches the UTF-16LE pipe name `LSM_API_service` or `Ctx_WinStation_API_service`, case-insensitive. The pipe names come from impacket 0.12.0 `tsts.py` (ncacn_np bindings, fetched this run).
- **Header:** the Signal, Sources, Thresholds and Evidence lines and the description are updated, and a `Revision: 2 (2026-12-06 …)` line is added. Property id 361 and the file name are unchanged.
- **Side effect:** on the original crafted attack trace (`361.session_enum.attack.pcap`), 361 now gives 4 alerts instead of 2: the two pipe opens plus the two binds. A full Windows session can raise two alerts (pipe open, then bind).

### 362 ntlm_capture_server_fixed_challenge: rev 1 → rev 2

- **Why:** the real captures (Samba smbclient 4.19.5 against an impacket 0.12.0 SimpleSMBServer set to the fixed challenge) carry ServerChallenge **1122334455667788**, over both SMB2 and SMB1. Rev 1 matched only 41×8 ("AAAAAAAA") and gave 0 alerts on both.
- **What the impacket 0.12.0 source shows** (`impacket/smbserver.py` at tag `impacket_0_12_0`, fetched this run):
  - 41×8 is only the `processConfigFile` fallback, used when the config has no `challenge` option (line 4656).
  - `SimpleSMBServer`, used by `examples/smbserver.py`, sets `challenge = "A"*16` (line 4886). That value is read as hex, so its default on the wire is **AA×8**, not 41×8.
  - 1122334455667788 is hard-coded for SMB1 basic security (line 2728). It is also the legacy Responder.conf default (`SpiderLabs/Responder` Responder.conf: `Challenge = 1122334455667788`). The current `lgandx/Responder` uses `Challenge = Random`.
- **Before:**
  ```
  memcmp(p+i+24, "AAAAAAAA", 8)
  ```
- **After:**
  ```
  memcmp(p+i+24, "AAAAAAAA", 8) || memcmp(..., "\xaa"x8, 8) || memcmp(..., "\x11\x22\x33\x44\x55\x66\x77\x88", 8)
  ```
  41×8 is kept, so the original crafted trace still alerts.
- **Untested value:** AA×8 comes from the source code and has **no lab trace**, so it is UNTESTED on the wire.
- **Header:** the Signal, Sources, Thresholds and Evidence lines and both descriptions are updated, and a `Revision: 2` line is added. Property id 362 and the file name are unchanged.

### Full re-test of the revised rules: `RESULT PASS`

Logs are in `retest-mmt/gate/`.

**361.gate.log:**
- Attack:
  - 361.session_enum.attack.pcap: 4 alerts (also the .pcapng copy)
  - samba-ad qwinsta.pcap: 1 alert
- Benign, all 0:
  - 361.session_enum.benign.pcap and its .pcapng copy
  - realtools.benign.pcap
  - samba-ad benign.pcap
  - the 7 attached benign-noise scenarios

**361.profiles.log:**
- qwinsta and benign with `--profiles rule-test`.
- Checksum-bad and pcapng copies give the same verdicts as the originals.

**361.info-smb.log:**
- The excluded `smb` scenario gives 0. Informational.

**362.gate.log:**
- Attack:
  - 362.forced_auth.attack.pcap: 2 alerts (also the .pcapng copy)
  - fixed-challenge: 1 alert
  - fixed-challenge-smb1: 1 alert
- Benign, all 0:
  - 362.forced_auth.benign.pcap and its .pcapng copy
  - realtools.benign.pcap
  - forced-auth benign.pcap
  - samba-ad benign.pcap
  - the 7 attached benign-noise scenarios

**362.profiles.log:**
- fixed-challenge, fixed-challenge-smb1 and benign with `--profiles rule-test`.
- Verdicts are the same as the originals.

**362.info.log:**
- The excluded `smb` scenario gives 0, and random-challenge gives 0. Both are informational.

**Header checks on the Mac:**
- `check_attack_signal.py --report report.md --rule mmt-rules/361… --rule mmt-rules/362…` gave RESULT PASS. The Attack, Signal, Sources and References comments are present, and the ids match the T1033 and T1187 sections of report.md.
- `uv run --locked pytest -q tests/test_attack_signal.py`: 93 passed.

### Profile re-test of the unrevised targeted rules: `RESULT PASS`

**Runs** (each pair with `--profiles rule-test`):

| Rule | Attack trace | Benign trace |
|---|---|---|
| 360 | dcsync | samba-ad/benign |
| 367 | trust-discovery | samba-ad/benign |
| 368 | psexec | samba-ad/benign |
| 369 | psexec | samba-ad/benign |
| 321 | loic/udp | loic/benign |

**Results:**
- Every run gave RESULT PASS, with the same verdict on the checksum-bad and pcapng copies.
- 320 on loic/udp gives `RESULT FAIL` (0 alerts), for the rate reason above. The log is kept as `gate/320.udp.profiles.log`.

## What stays crafted-only, and why

- **366 smb1_eternalblue_nttrans_trans2_secondary (T1210, EternalBlue):**
  - Real traffic would need exploit code, which is out of scope for this refresh (shared README: no exploit code, no shellcode).
  - The evidence is still the crafted G3 trace (NT Trans plus Trans2 Secondary, no payload).
  - On real traffic, the rule gives 0 on all 23 new traces, including the SMB1 benign-noise `smb` scenario (excluded, informational).
- **346 / 347 / 348 TeamViewer (T1219):**
  - TeamViewer is a proprietary client with no open-source Linux implementation of its protocol, so no real-protocol lab trace could be produced.
  - The evidence is still the batch-2 emulator traces.
  - All three rules give 0 on all 23 new traces.
- **Other rules not re-targeted:** every other batch-2 rule outside the six targeted techniques keeps its batch-2 evidence (see mmt-G1/G2/G3.md). This refresh adds only the benign cross-check above for them.

## Uncertainty

- **Server refusals:** Samba is a DC, not a Windows host. It refuses SVCCTL service creation and the TSTS pipe. The client requests are real, but rule 361's bind path and the success path of 368/369 were not seen against a real Windows server.
- **No benign DC-to-DC replication:** this was not built (see the shared README). Rule 360 still alerts on legitimate replication between DCs, so DC pairs must be allow-listed at deployment.
- **No lab trace for two variants:** 362's AA×8 value and 361's `Ctx_WinStation_API_service` pipe branch have no lab trace.
- **Memory check:** `--valgrind` is UNTESTED (shim limitation).

## Exact commands (DGX, `ssh dgx-spark-remote`)

```bash
. ~/experiments/attack-us26-b2/bin/env.sh               # MMT shim, mmt-test-rule = skills/mmt-rule-generator/scripts/test_rule.sh
W=~/experiments/attack-us26-b2/refresh/retest-mmt       # rules/ = mmt-rules/*.xml copies, traces/ = <lab>__<mode>.pcap copies
bash $W/setup.sh                                         # copy traces with unique names, sha256sum (matches MANIFEST.tsv)
bash $W/matrix.sh                                        # every rule x 23 traces: mmt-test-rule --rule R --id ID --benign traces/<each>.pcap (3 in parallel)
bash $W/gate.sh                                          # 361/362 rev 2: full gate, --profiles rule-test, informational runs, rev-2 matrix
bash $W/gate2.sh                                         # 360, 367, 368, 369, 321, 320 with --profiles rule-test on the lab out/ traces
bash $W/insp.sh; bash $W/insp2.sh; bash $W/insp3.sh      # tshark marker checks in cyberlab/tools:local + alert-to-frame attribution
# e.g. the 361 gate:
mmt-test-rule --rule rules/361.remote_session_enum_tsts.xml --id 361 \
  --attack $G3/pcap/361.session_enum.attack.pcap --attack $G3/pcapng/361.session_enum.attack.pcapng --attack $L/samba-ad/out/qwinsta.pcap \
  --benign $G3/pcap/361.session_enum.benign.pcap --benign $G3/pcapng/361.session_enum.benign.pcapng --benign $G3/pcap/realtools.benign.pcap \
  --benign $L/samba-ad/out/benign.pcap --benign $L/benign-noise/out/{win-keepalive,tls-retry-reset,browser-cdn-burst,dns,rdp,internet-scan,tls-retry-reset-nat}.pcap
#   (G3=~/experiments/attack-us26-b2/rulegen/mmt-G3, L=~/experiments/attack-us26-b2/refresh/labs)
```

On the Mac (repo root):

```bash
python3 skills/mmt-rule-generator/scripts/check_attack_signal.py --report examples/2026-12-05-attack-us26-batch2/report.md \
  --rule examples/2026-12-05-attack-us26-batch2/mmt-rules/361.remote_session_enum_tsts.xml \
  --rule examples/2026-12-05-attack-us26-batch2/mmt-rules/362.ntlm_capture_server_fixed_challenge.xml   # RESULT PASS
uv run --locked pytest -q tests/test_attack_signal.py                                                    # 93 passed
```

The scripts and logs are in `lab/shared/retest-mmt/`. No pcaps are copied there.
- `matrix/<id>.log`: rev 1, every rule.
- `matrix/36{1,2}.rev2.log`: rev 2 of the two revised rules.
- `gate/*.log`
- `inspect/tshark-markers.txt`


## Forced-auth with private->outside addressing

Added 2026-12-06 (final refresh). The four original forced-auth traces put both ends on TEST-NET addresses (192.0.2.32 -> 192.0.2.10), so neither side is RFC 1918. The lab now has five `wan-*` modes that use cyberlab's fake-WAN addressing: the coerced client sends from the internal RFC 1918 address 10.20.0.32 to the capture server on the fake-WAN address 192.0.2.10 (private -> outside). The RFC 1918 addresses are /32 aliases added at run time, because cyberlab's policy accepts only TEST-NET `ipam` subnets. See `lab/shared/README.md` and `lab/shared/forced-auth/mission.md`. Every new trace passed `cyberlab run` / `verify` (expect.json checks the private -> outside direction) and the `rule-test` profile set (checksum-bad, pcapng).

| trace (`lab/shared/forced-auth/out/`) | what is on the wire |
|---|---|
| `wan-stock-challenge` | **stock** impacket 0.12.0 `smbserver.py -smb2support`, no challenge option: serverChallenge **0xAA x8**. `SimpleSMBServer` sets config `challenge = "A"*16`, read as hex; the example's "4141…" comment is wrong. This is the first lab trace for the AA x8 value. |
| `wan-fixed-challenge` | SMB2, fixed 1122334455667788 |
| `wan-fixed-challenge-smb1` | SMB1 (NT1), fixed 1122334455667788 |
| `wan-random-challenge` | SMB2, random per-start challenge; the NTLM AUTHENTICATE still leaves the network |
| `wan-benign` | the same client to the internal Samba file server 10.20.0.20 (private -> private) |

No rule was changed. Each skill's `test_rule.sh` ran with checksum mode none (MMT has no checksum option). The benign set was `wan-benign`, the old `forced-auth/benign` and the 7 attached benign-noise scenarios; `smb` was excluded and run as information.

| rule | wan-stock | wan-fixed | wan-fixed-smb1 | wan-random | wan-benign | old benign | 7 benign-noise | smb (info) | result |
|---|---|---|---|---|---|---|---|---|---|
| 362 rev 2 | **1** | **1** | **1** | 0 (info; random challenges are not covered by design) | 0 | 0 | 0 | 0 | **RESULT PASS**; `--profiles rule-test` PASS (checksum-bad and pcapng give the same verdict on all 4 traces) |

- 362 is direction-free (it keys on the server's CHALLENGE), so the private -> outside addressing changes nothing for it. The new evidence is the stock-server trace: the AA x8 branch of rev 2 now fires on a real impacket 0.12.0 capture, where before it had only the source code behind it.
- Commands (DGX): `bash ~/experiments/attack-us26-b2/refresh/fa-wan-retest.sh`. The MMT runs are `mmt-test-rule --rule mmt-rules/362.ntlm_capture_server_fixed_challenge.xml --id 362 --attack <wan-stock,wan-fixed,wan-fixed-smb1> --benign <wan-benign, benign, 7 benign-noise>`, an information run on `wan-random-challenge` + `smb`, and a `--profiles rule-test` run. Logs: `lab/shared/retest-fa-wan/logs/mmt-362-*.log`.
