# Snort 3 batch-2 rules — Linux-only evidence refresh on real-protocol lab traces (issue #91, PR #130)

**Result:** on real-protocol lab traffic, every targeted batch-2 Snort rule that a refresh trace exercises now fires: 1091301 (DCSync), 1091306 (qwinsta, after revision), 1091310 and 1091311 (PsExec/SVCCTL), 1091340 (trust discovery, cleartext bind only), 1091335 (forced auth, fixed challenge over SMB2 and SMB1) and 1091102 (LOIC UDP). The exception is 1091305 (T1033 legacy Ctx_WinStation interface): it gets 0 on qwinsta because no real trace uses that interface, so real traffic does not exercise it and it stays on crafted evidence. One rule was revised: 1091306 rev 1 → rev 2 (T1033 LSM_API_service), which missed the real qwinsta trace. The expected miss is forced-auth/random-challenge for 1091335. All rules give 0 alerts on every benign trace and every benign-noise scenario. Every `test_rule.sh` run below ends `RESULT PASS`, except the rev-1 1091306 run, which is kept as the before-evidence (`RESULT FAIL`, 0 alerts on qwinsta).

Scope: `report.md` and `evidence/` (and the writers' `snort-G3.md`) still describe and score 1091306 rev 1. This refresh did not regenerate or edit them. This file and `rules/1091305.T1033-System_Owner-DCERPC.rules` are the record of rev 2.

- Date: 2026-12-06 (runs 2026-12-06 00:02–00:11 UTC).
- Host: DGX (`ssh dgx-spark-remote`, arm64, Ubuntu 24.04, Docker 29.2.1), work dir `~/experiments/attack-us26-b2/refresh/retest-snort/`; max 3 own containers at a time.
- Engine: `INFO image snort-rule-generator/snort:3.7.3.0 7a0cabd7a93c 3.7.3.0` (snort.sh info). Skill: snort-rule-generator v1.9.0 scripts from the writers' clone `~/workspace/montimage-projects/srg-attack-us26-b2` (main f0f4c4d). Checksum mode: `-k none` (snort.sh replay default) for every count below.
- Rules tested: all 36 batch-2 rule files in `rules/` (46 alerting sids + 5 flowbits:noalert helpers). Per-sid gate runs used the snort-G3 per-sid files (`rulegen/snort-G3/repo/rules/<sid>.*.rules`; their `alert` lines are byte-identical to the bundled files) and `rules/1091102.T1498.001-Network_Denial_of_Service-UDP1.rules`.
- Fairness: only lab traces (the shared refresh labs and the writers' original cyberlab labs). No dataset pcap and no CSE-CIC-IDS2018 benign subset was read or used for tuning.

## Era and tool versions

| Component | Version | Era check |
|---|---|---|
| impacket (client, rogue smbserver) | 0.12.0 (released 2024-05) | inside the US26 window 2024-01 .. 2026-05 |
| Samba AD DC / smbd / smbclient | 4.19.5 (Ubuntu 24.04 package) | inside the window |
| LOIC | cyberlab `loic` template, clean-room Python reimplementation (not the Windows tool) | n/a (reimplementation) |
| benign-noise | cyberlab 1.8.0 built-in benign library, 8 scenarios | n/a |
| cyberlab | v1.8.0 @123cef8 | — |

## Traces used

All from `~/experiments/attack-us26-b2/refresh/labs/<lab>/out/<mode>.pcap` on the DGX (the copies under `refresh/traces/` are identical; `labs/*/out` is used because `test_rule.sh` needs the `verify.json` beside each pcap). Every trace: cyberlab 1.8.0, origin `lab capture`, `cyberlab verify` PASS (checked again by `test_rule.sh` provenance). Lab docs: `lab/shared/README.md`, `lab/shared/MANIFEST.tsv`.

| Lab/mode | sha256 (12) | frames | kind |
|---|---|---|---|
| loic/benign | 23229ba10642 | 50 | reimplementation |
| loic/http | bece6d2fc212 | 1200 | reimplementation |
| loic/tcp | 431446e7fa7f | 960 | reimplementation |
| loic/udp | 0ec4d485b375 | 200 | reimplementation |
| samba-ad/benign | f381a0104c06 | 159 | real-tool |
| samba-ad/dcsync-nopriv | ebf970e05ab6 | 46 | real-tool |
| samba-ad/dcsync | 87298b341850 | 125 | real-tool |
| samba-ad/psexec | 7e3361542465 | 167 | real-tool |
| samba-ad/qwinsta | 5e80d2ec63a0 | 40 | real-tool |
| samba-ad/share-removal | bc36bf0e3be9 | 95 | real-tool |
| samba-ad/trust-discovery | 67ce1a7ff2f3 | 87 | real-tool |
| forced-auth/benign | b18c55305595 | 58 | real-tool |
| forced-auth/fixed-challenge-smb1 | c43aaf9aee21 | 33 | real-tool |
| forced-auth/fixed-challenge | 7b449a15a8b4 | 44 | real-tool |
| forced-auth/random-challenge | 175d437d7203 | 43 | real-tool |
| benign-noise/browser-cdn-burst | 78de9bf19e02 | 190 | reimplementation (benign library) |
| benign-noise/dns | 1d113e5ef945 | 20 | reimplementation (benign library) |
| benign-noise/internet-scan | 9d7d5bc3b8e4 | 45 | reimplementation (benign library) |
| benign-noise/rdp | c78cfbf63541 | 30 | reimplementation (benign library) |
| benign-noise/smb | c92490b5f4f9 | 42 | reimplementation (benign library) |
| benign-noise/tls-retry-reset-nat | 9ca2a98ae898 | 180 | reimplementation (benign library) |
| benign-noise/tls-retry-reset | b1d3d022d854 | 36 | reimplementation (benign library) |
| benign-noise/win-keepalive | 147da406c508 | 74 | reimplementation (benign library) |

## 1. Targeted re-test (real traffic)

Screening matrix: all 36 rule files concatenated, one `snort.sh replay` per trace, alerts counted per sid (`retest-snort/matrix-counts.tsv` = rev 1 rules, `matrix-rev2-counts.tsv` = after the revision). Only these sids alert anywhere; every other (trace, sid) pair is 0:

| Trace | rev 1 rules | after revision |
|---|---|---|
| samba-ad/dcsync | 1091301: 1 | 1091301: 1 |
| samba-ad/psexec | 1091310: 3, 1091311: 2 | same |
| samba-ad/qwinsta | **none** | 1091306: 1 |
| samba-ad/trust-discovery | 1091340: 1 | same |
| forced-auth/fixed-challenge | 1091335: 1 | same |
| forced-auth/fixed-challenge-smb1 | 1091335: 1 | same |
| loic/udp | 1091102: 197 | same |
| all other 16 traces (incl. every benign trace and all 8 benign-noise scenarios) | none | none |

### Per-rule gate runs (`test_rule.sh`)

#### T1003.006 DCSync — 1091301 (rev 1, unchanged)

| Trace | Role | Alerts | Verdict |
|---|---|---|---|
| samba-ad/dcsync | attack | 1 | PASS (fires on the sealed, auth-level 6 IDL_DRSGetNCChanges opnum 3 request; opnum is in the cleartext PDU header) |
| samba-ad/benign, forced-auth/benign | benign | 0, 0 | PASS |
| 8 benign-noise scenarios (all attached) | benign | 0 each | PASS |
| samba-ad/dcsync-nopriv | extra | 0 | expected: only the PKT_INTEGRITY DRSUAPI bind is on the wire (Samba refuses unsealed DsGetNCChanges), the alerting opnum-3 request is never sent |
| samba-ad/psexec, qwinsta, trust-discovery, share-removal | extra | 0 each | no DRSUAPI |
| checksum-bad and pcapng profiles of dcsync/benign | profile | 1 / 0 with `-k none` | PASS |

Result: `RESULT PASS` (`1091301-refresh.txt`, `1091301-profiles.txt`). The EPM (port 135) request with opnum 3 (ept_map) in the same trace does not fire: the flowbit scopes the opnum check to the DRSUAPI-bound connection.

#### T1033 qwinsta/quser — 1091305 (rev 1, unchanged) and 1091306 (rev 1 → rev 2)

| Rule | Trace | Role | Alerts | Verdict |
|---|---|---|---|---|
| 1091306 rev 1 | samba-ad/qwinsta | attack | **0** | **FAIL** — Samba answers the SMB2 CREATE of `LSM_API_service` with STATUS_OBJECT_NAME_NOT_FOUND (0xc0000034), so the DCE/RPC bind and RpcOpenEnum that rev 1 keys on never follow (`1091306-rev1-refresh.txt`) |
| 1091306 rev 2 | samba-ad/qwinsta | attack | 1 | PASS (frame 35, SMB2 CREATE `LSM_API_service`) |
| 1091306 rev 2 | G3 crafted 1091305.tsts_session_enum/attack-lsm | attack (original) | 2 | PASS |
| 1091306 rev 2 | G3 crafted benign.pcap; G3 smb-benign.samba benign-smb2, benign-smb1; samba-ad/benign; forced-auth/benign | benign | 0 each | PASS |
| 1091306 rev 2 | 7 attached benign-noise scenarios, G3 lab and refresh lab | benign | 0 each | PASS |
| 1091306 rev 2 | smb scenario (excluded, both labs) | extra | 0, 0 | informational |
| 1091306 rev 2 | G3 attack-legacy (Ctx_WinStation pipe), samba-ad psexec/trust-discovery/share-removal/dcsync/dcsync-nopriv, forced-auth fixed/smb1/random | extra | 0 each | as expected |
| 1091306 rev 2 | checksum-bad and pcapng profiles of qwinsta/benign | profile | 1 / 0 with `-k none` | PASS |
| 1091305 rev 1 | samba-ad/qwinsta | extra | 0 | expected: impacket 0.12.0 tstool qwinsta uses TermSrvEnumeration on LSM_API_service, never the legacy Ctx_WinStation_API_service pipe. 1091305 is **not exercised by real traffic**; its gate stays on the crafted attack-legacy trace (3 alerts) |
| 1091305 rev 1 | samba-ad/benign, forced-auth/benign, 7 attached benign-noise | benign | 0 each | PASS |

Results: 1091306 rev 2 `RESULT PASS` (`1091306-rev2-full.txt`: original lab + new traces; `1091306-rev2-refresh.txt`; `1091306-profiles.txt`); 1091305 `RESULT PASS` (`1091305-refresh.txt`).

#### T1569.002 PsExec / SVCCTL — 1091310, 1091311 (rev 1, unchanged)

| Rule | Trace | Role | Alerts | Verdict |
|---|---|---|---|---|
| 1091310 (PSEXESVC UTF-16LE) | samba-ad/psexec | attack | 3 | PASS |
| 1091311 (svcctl RCreateServiceW, opnum 12) | samba-ad/psexec | attack | 2 | PASS — the two opnum-12 requests (frames 49, 85); opnum 15 (ROpenSCManagerW) and 16 (ROpenServiceW) do not fire |
| both | samba-ad/benign, forced-auth/benign, 7 attached benign-noise | benign | 0 each | PASS |
| both | smb scenario (excluded), qwinsta, share-removal, dcsync | extra | 0 each | informational |
| both | checksum-bad, pcapng profiles of psexec/benign | profile | same verdicts with `-k none` | PASS |

Results: `RESULT PASS` (`1091310-refresh.txt`, `1091311-refresh.txt`, `*-profiles.txt`). Note: the shared README's samba-ad table pairs "RCreateServiceW opnum 15"; on the wire (tshark `dcerpc.opnum`) and per MS-SCMR / impacket scmr.py, RCreateServiceW is opnum 12 and ROpenSCManagerW opnum 15. The MANIFEST note ("ROpenSCManagerW/RCreateServiceW (opnum 12/15)") lists the names in the opposite order of the numbers. README not edited. (Fixed 2026-12-06 in the shared README, MANIFEST and samba-ad lab files; samba-ad expect.json now checks opnum 12.)

#### T1482 domain trust discovery — 1091340 (rev 1, unchanged)

| Trace | Role | Alerts | Verdict |
|---|---|---|---|
| samba-ad/trust-discovery | attack | 1 | PASS — the cleartext simple-bind connection (tcp stream 2, searchRequest frame 27, filter `(objectClass=trustedDomain)` visible) |
| same trace, SASL GSSAPI sign+seal connection (stream 5) | (part of the attack trace) | 0 | expected: the filter is encrypted ("SASL GSS-API Privacy" payload); Snort cannot see it. Sealed LDAP is the Windows default (AD tools sign+seal), so on real AD networks this rule only sees cleartext LDAP (ldapsearch -x, simple binds, legacy tools) |
| same trace, impacket GetADUsers (stream 7, NTLM bind) | (part of the attack trace) | 0 | expected: no trustedDomain filter |
| samba-ad/benign, 8 benign-noise (all attached) | benign | 0 each | PASS |
| checksum-bad, pcapng profiles | profile | 1 / 0 with `-k none` | PASS |

Result: `RESULT PASS` (`1091340-refresh.txt`, `1091340-profiles.txt`).

#### T1187 forced authentication — 1091335 (rev 1, unchanged)

| Trace | Role | Alerts | Verdict |
|---|---|---|---|
| forced-auth/fixed-challenge (SMB2, challenge 1122334455667788) | attack | 1 | PASS |
| forced-auth/fixed-challenge-smb1 (SMB1 NT1) | attack | 1 | PASS |
| forced-auth/random-challenge | extra | **0** | **missed, as expected**: the rule keys on fixed capture-tool challenges (0xAA×8, "AAAAAAAA", 1122334455667788). A capture server that draws a random challenge (impacket SimpleSMBServer with a per-start random challenge, as ntlmrelayx's SMB server mode does) is indistinguishable from a real server at the challenge field. Not a rule defect; a documented evasion |
| forced-auth/benign, samba-ad/benign, 7 attached benign-noise | benign | 0 each | PASS |
| smb scenario (excluded), samba-ad attack traces | extra | 0 each | informational |
| checksum-bad, pcapng profiles | profile | same verdicts with `-k none` | PASS |

Result: `RESULT PASS` (`1091335-refresh.txt`, `1091335-profiles.txt`).

#### T1498.001 LOIC UDP (UDP1/UDP2) — 1091102 (rev 1, unchanged); also 1091101

| Trace | Role | Alerts | Verdict |
|---|---|---|---|
| loic/udp | attack | 197 (200 datagrams carrying "U dun goofed"; detection_filter count 3 / 5 s by_src) | PASS |
| loic/benign | benign | 0 | PASS |
| 8 benign-noise (all attached) | benign | 0 each | PASS |
| loic/tcp, loic/http | extra | 0, 0 | informational |
| checksum-bad, pcapng profiles | profile | 197 / 0 with `-k none` | PASS |

Result: `RESULT PASS` (`1091102-refresh.txt`, `1091102-profiles.txt`). Caveat: loic is a clean-room reimplementation of LOIC's wire behaviour, not the Windows tool; the hit shows the rule works on a real socket flow with real pacing, not that the tool's string matches. 1091101 (empty-payload hping3 UDP flood) gives 0 on loic/udp, as designed (LOIC UDP datagrams carry a payload).

**What fires on loic/tcp and loic/http:** no batch-2 Snort rule (all 46 sids: 0). The batch-2 T1499 rules key on other tools' specifics (hping3 window-512 SYN, Metasploit synflood, slowhttptest referer, slowloris UA, GoldenEye content-type, HULK Accept-Charset); LOIC TCP/HTTP floods were covered by the pilot's batch-1 rules (`examples/2026-12-02-attack-us26`), not re-tested here.

## 2. Default benign set (all batch-2 rules × all benign-noise scenarios)

Source: the matrix runs above (`matrix-counts.tsv`, `matrix-rev2-counts.tsv`): all 46 alerting sids against the 8 refresh benign-noise traces, `-k none`. Exclusions follow `skills/snort-rule-generator/references/lab-traffic.md` → *Default benign set*. `tls-retry-reset-nat` has no row in that table, so by its rule ("attached = every scenario whose row does not name the rule's class") it is attached for every rule; read as a variant of `tls-retry-reset`, it would be excluded for 1091134 only — 0 alerts either way. The rules use `any` on both sides (no `$HOME_NET`/`$EXTERNAL_NET`), and `snort.sh` keeps `HOME_NET = 'any'`, so the scenarios' pinned HOME_NET (198.51.100.160/28) does not change any verdict. Caveat: the attached/excluded classes for the G1/G2 rules (whose writers did not attach the set) were assigned in this refresh after the screen; since every cell is 0, no assignment changes a verdict.

**Result: 0 alerts in every (rule, scenario) cell — 368 pairs, 342 included (all 0, PASS), 26 excluded (all 0, informational).**

| sid | rev | rule | win-keepalive | tls-retry-reset | browser-cdn-burst | dns | rdp | smb | internet-scan | tls-retry-reset-nat | excluded by row |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1091101 | 1 | T1498.001 empty-payload UDP flood (hping3/Caldera) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091102 | 1 | T1498.001 LOIC UDP flood default message | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091110 | 1 | T1498.002 Fraggle chargen UDP flood | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091111 | 1 | T1498.002 Smurf ICMP echo flood | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091112 | 1 | T1498.002 dnsdrdos fixed google.com A-query reflection flood | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | dns — DNS |
| 1091120 | 1 | T1499.001 hping3 SYN flood window 512 no options | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | 0 | browser-cdn-burst — connection rates |
| 1091121 | 1 | T1499.001 Metasploit synflood (small window, high TTL) | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | 0 | browser-cdn-burst — connection rates |
| 1091130 | 1 | T1499.002 slowhttptest slow HTTP (TESTING_PURPOSES_ONLY referer) | 0 (excl.) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | win-keepalive — slow HTTP |
| 1091131 | 1 | T1499.002 slowloris.pl partial HTTP (typo MSIE User-Agent) | 0 (excl.) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | win-keepalive — slowloris |
| 1091132 | 1 | T1499.002 DHCP starvation DISCOVER flood | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091133 | 1 | T1499.002 SYN-ACK reflection flood | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | 0 | browser-cdn-burst — connection rates |
| 1091134 | 1 | T1499.002 TCP reset flood | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | 0 | 0 | tls-retry-reset — reset bursts / RST floods |
| 1091140 | 1 | T1499.003 GoldenEye HTTP flood (x-url-encoded content-type) | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | 0 | browser-cdn-burst — HTTP floods |
| 1091141 | 1 | T1499.003 HULK HTTP flood (fixed Accept-Charset) | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | 0 | browser-cdn-burst — HTTP floods |
| 1091201 | 1 | T1048.003 Caldera FTP exfiltration - STOR <timestamp>-exfil-<paw>- archive | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091203 | 1 | T1048.003 ICMP exfiltration - echo requests carrying non-ping data (hping3 -E style) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091205 | 1 | T1071.004 dnscat2 DNS tunnel query (dnscat. prefix, direct mode) | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | dns — DNS |
| 1091206 | 1 | T1071.004 DNS tunnel - repeated queries with long hex-encoded first label (dnscat2 domain mode) | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | dns — DNS |
| 1091209 | 1 | T1205.001 Port knocking - SYNs to knockd default knock ports | 0 | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | internet-scan — port sweeps |
| 1091211 | 1 | T1219 TeamViewer protocol command header on TCP 5938 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091212 | 1 | T1219 TeamViewer protocol header on UDP 5938 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091213 | 1 | T1219 DNS lookup of a TeamViewer infrastructure host (*.teamviewer.com) | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | dns — DNS |
| 1091215 | 1 | T1557.003 DHCPig DHCP starvation - spoofed DE:AD client hardware address | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091217 | 1 | T1565.002 spoofed DNS answer - dnschef form (AA+RA, TTL 0, OPT dropped) | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | 0 | 0 | dns — DNS |
| 1091219 | 1 | T1571 SSH client identification string to a non-standard port | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091221 | 1 | T1595.002 Nmap Scripting Engine HTTP User-Agent (nmap NSE scan) | 0 | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | internet-scan — scans |
| 1091222 | 1 | T1595.002 Nmap NSE nmaplowercheck 404-probe URI | 0 | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | internet-scan — scans |
| 1091223 | 1 | T1595.003 Dirb scanner not-found probe /randomfile1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | internet-scan — scans |
| 1091224 | 1 | T1595.003 Web content discovery - burst of HTTP 404 responses to one client | 0 | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | internet-scan — scans |
| 1091225 | 1 | T1595.003 GoBuster scanner User-Agent | 0 | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | internet-scan — scans |
| 1091301 | 1 | T1003.006 DCSync - DRSUAPI IDL_DRSGetNCChanges request (opnum 3) on a DRSUAPI-bound connection | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091305 | 1 | T1033 remote session enumeration - MS-TSTS LegacyApi RpcWinStationEnumerate/QueryInformation (quser, qwinsta) | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | smb — SMB |
| 1091306 | 2 | T1033 remote session enumeration - open of MS-TSTS pipe LSM_API_service (quser, qwinsta) | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | smb — SMB |
| 1091310 | 1 | T1569.002 PsExec - PSEXESVC service binary, service or pipe name over SMB | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | smb — SMB |
| 1091311 | 1 | T1569.002 remote service creation - MS-SCMR RCreateServiceW (opnum 12) over SMB | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | smb — SMB |
| 1091315 | 1 | T1210 EternalBlue MS17-010 - SMB1 NT_TRANSACT with function 0 and a >=64KiB FEA list | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | smb — SMB |
| 1091316 | 1 | T1210 EternalBlue MS17-010 - SMB1 TRANSACTION2_SECONDARY data fragment (FEA list continuation) | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | smb — SMB |
| 1091320 | 1 | T1210 vsftpd 2.3.4 backdoor trigger - USER name ending in :) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091321 | 1 | T1210 ProFTPD mod_copy SITE CPFR/CPTO file copy (CVE-2015-3306) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091322 | 1 | T1210 ProFTPD 1.3.3c backdoor trigger - HELP ACIDBITCHEZ | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091325 | 1 | T1204.001 malicious link - wget downloaded a Windows executable (MZ) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091326 | 1 | T1204.001 malicious link - wget downloaded a Linux ELF executable | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091330 | 1 | T1586.001 THC Hydra User-Agent - web login brute force | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091331 | 1 | T1586.001 web login brute force - more than 10 password form POSTs from one source in 10 s | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091335 | 1 | T1187 forced authentication - SMB server answers with a fixed NTLM challenge (impacket smbserver or capture tool) | 0 | 0 | 0 | 0 | 0 | 0 (excl.) | 0 | 0 | smb — SMB |
| 1091340 | 1 | T1482 domain trust discovery - LDAP search filter for trustedDomain objects | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |
| 1091345 | 1 | T1176.001 browser extension posts visited URLs (Origin chrome-extension) over cleartext HTTP | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | none (all 8 attached) |

## 3. Revisions

### 1091306 rev 1 → rev 2 (`rules/1091305.T1033-System_Owner-DCERPC.rules`, second block)

Why: rev 1 misses the real attack traffic it targets. On the real qwinsta trace (impacket 0.12.0 tstool qwinsta vs Samba 4.19.5), the client opens `\pipe\LSM_API_service` (SMB2 CREATE, frame 35), Samba refuses it (STATUS_OBJECT_NAME_NOT_FOUND), and no DCE/RPC bind or RpcOpenEnum follows. Rev 1 needed the TermSrvEnumeration bind (helper flowbit) and opnum 0, so it gave 0 alerts. The pipe open is the first and always-present client marker (a refused open still shows the intent; an accepted one is followed by the bind rev 1 used).

Before (rev 1):
```
alert tcp any any -> any [139,445] (msg:"US26 helper MS-TSTS TermSrvEnumeration bind (88143fd0-c28d-4b2b-8fef-8d882f6a9390)"; flow:to_server,established; content:"|05 00 0b|"; content:"|d0 3f 14 88 8d c2 2b 4b 8f ef 8d 88 2f 6a 93 90|",distance 29,within 16,fast_pattern; flowbits:set,us26.tsts_enum; flowbits:noalert; sid:1091308; rev:1;)
alert tcp any any -> any [139,445] (msg:"US26 T1033 remote session enumeration - MS-TSTS TermSrvEnumeration RpcOpenEnum (quser, qwinsta)"; flow:to_server,established; flowbits:isset,us26.tsts_enum; content:"|05 00 00|"; content:"|10 00 00 00|",distance 1,within 4; byte_test:2,=,0,14,relative,little; classtype:attempted-recon; reference:url,attack.mitre.org/techniques/T1033/; sid:1091306; rev:1;)
```

After (rev 2):
```
alert tcp any any -> any [139,445] (msg:"US26 T1033 remote session enumeration - open of MS-TSTS pipe LSM_API_service (quser, qwinsta)"; flow:to_server,established; content:"L|00|S|00|M|00|_|00|A|00|P|00|I|00|_|00|s|00|e|00|r|00|v|00|i|00|c|00|e|00|",nocase,fast_pattern; classtype:attempted-recon; reference:url,attack.mitre.org/techniques/T1033/; sid:1091306; rev:2;)
```

Minimal change: one content on the UTF-16LE pipe name, same header, ports, flow and classtype, following the PSEXESVC-name pattern of 1091310. The helper sid 1091308 is removed: nothing else checks `us26.tsts_enum`, and a set-but-unchecked flowbit fails the lint's `--warn-flowbits` check. The header comment's Signal, Thresholds, Evidence and Lab lines are updated; Attack, Sources and References are unchanged. File name unchanged. 1091305 (legacy Ctx_WinStation_API_service) stays rev 1: no real trace exercises it, so there is no evidence of a miss.

Recall and precision after the change: the crafted original attack-lsm 2 alerts (rev 1: 2), real qwinsta 1 (rev 1: 0); 0 on every benign trace of the original test plus the new ones (`1091306-rev2-full.txt`, `RESULT PASS`). Look-alike accepted: every remote open of LSM_API_service alerts, including TermSrvSession/TermSrvNotification use by other remote session-admin tools (impacket tstool's other commands, Remote Desktop Services management); these are the same administrative class the rule is meant to surface.

No other rule needed a revision: every other targeted rule fires on its real trace and no rule fires on any included benign trace.

## How the attack works and how the rule detects it

### 1091306 rev 2 (T1033, in rules/1091305.T1033-System_Owner-DCERPC.rules)

**Attack.** An operator runs quser or qwinsta with /server:HOST (or impacket tstool qwinsta) to list who is logged on to a remote Windows host. The client opens the named pipe \pipe\LSM_API_service over SMB (IPC$), binds the MS-TSTS TermSrvEnumeration interface (88143fd0-c28d-4b2b-8fef-8d882f6a9390) and calls RpcOpenEnum / RpcGetEnumResult to read the session list, user names and domains.

**Signal.** SMB client to server on 139/445: an SMB CREATE (SMB2 CREATE or SMB1 NT_CREATE_ANDX) whose file name is the UTF-16LE string LSM_API_service. It is distinctive because only remote session-management tools open this pipe remotely; file access, printing, and the usual srvsvc/wkssvc/lsarpc/samr/netlogon pipes use other names. It is sent before the bind, and still sent when the server refuses the pipe, as Samba 4.19.5 does in the lab.

**Rule logic.** `alert tcp any any -> any [139,445]`, `flow:to_server,established`, one `content` on the UTF-16LE pipe name (nocase, fast_pattern), no threshold and no flowbit: each CREATE of the pipe alerts once.

**Look-alikes.** Other remote uses of the same pipe (TermSrvSession and TermSrvNotification, used by remote session tools such as tstool's logoff/msg/tscon or Remote Desktop Services management) alert too; they are the same administrative activity. Ordinary SMB sessions do not: 0 alerts on samba-ad/benign (Kerberos logon, sysvol listing, file write/read), forced-auth/benign, smb-benign.samba SMB2/SMB1 sessions, the crafted srvsvc/wkssvc/lsarpc benign trace, and all benign-noise scenarios including the smb scenario.

**Evasions.** SMB 3 encryption hides the CREATE file name, and the rule then sees nothing (as it would not see the bind either). The legacy LegacyApi interface on \pipe\Ctx_WinStation_API_service is covered by 1091305, not this rule. RPC over TCP (ncacn_ip_tcp) instead of named pipes would avoid the pipe name; impacket tstool and quser/qwinsta use the named pipe.

**Sources.**
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/impacket/dcerpc/v5/tsts.py — TermSrvEnumeration 88143fd0-c28d-4b2b-8fef-8d882f6a9390 on \pipe\LSM_API_service (and LegacyApi on \pipe\Ctx_WinStation_API_service); fetched in this refresh
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/examples/tstool.py — qwinsta implemented with TermSrvEnumeration hRpcOpenEnum / hRpcGetEnumResult; fetched in this refresh
- Detection: none found — searched: ET Open emerging-all, Snort 3 community (snort-G3 writer's search; ET sid 2023213 matches qwinsta output text, not the RPC call)

**References.**
- ATT&CK: T1033 https://attack.mitre.org/techniques/T1033/ — System Owner/User Discovery (page fetched in this refresh)
- CVE: none found — searched: ATT&CK T1033 page, impacket tsts.py; session enumeration is a feature, not a vulnerability

## 4. Crafted-only (not re-tested on real traffic) and why

Built from the `# Evidence:` lines of `rules/*.rules` that say crafted (`grep -H '^# Evidence:' rules/*.rules | grep -i crafted`) and the writers' notes. The snort-G3 writer says the task's evidence policy asked for crafted inert traces for exploit and credential tools. Those traces were written from the tool sources, not from the tools' own traffic (snort-G3.md).

| Rule(s) | Technique | Original evidence | After this refresh | Why it stays crafted-only |
|---|---|---|---|---|
| 1091301 | T1003.006 DCSync | crafted | **real**: samba-ad/dcsync, 1 alert | — (the unsealed opnum-3 variant cannot be produced: Samba requires packet privacy for DRSUAPI replication, so dcsync-nopriv carries only the bind) |
| 1091306 | T1033 TermSrvEnumeration | crafted | **real** (rev 2): samba-ad/qwinsta, 1 alert | — |
| 1091310, 1091311 | T1569.002 PsExec/SVCCTL | crafted | **real**: samba-ad/psexec, 3 and 2 alerts | — (renamed-service and sealed variants stay crafted) |
| 1091305 | T1033 LegacyApi (Ctx_WinStation_API_service) | crafted | crafted only | impacket 0.12.0 tstool qwinsta uses TermSrvEnumeration on LSM_API_service. No refresh trace opens the legacy interface, and Samba implements neither |
| 1091315, 1091316 | T1210 EternalBlue MS17-010 SMB1 | crafted, inert filler | crafted only | out of scope: producing the traffic needs exploit code (shared README, "No weapons") |
| 1091211, 1091212, 1091213 | T1219 TeamViewer TCP/UDP 5938, DNS | crafted from nDPI/ET byte descriptions | crafted only | the snort-G2 writer ran no real TeamViewer client ("no real TeamViewer client was run"; traces crafted from nDPI teamviewer.c and ET 2008794/2008795). The refresh built no TeamViewer lab. Timing and framing are untested, and the 443/80 fallback is not covered |
| 1091320, 1091321, 1091322 | T1210 FTP (vsftpd 2.3.4 backdoor, ProFTPD mod_copy CVE-2015-3306, ProFTPD 1.3.3c backdoor) | crafted (benign also lab capture, ProFTPD) | crafted only | the refresh produced no FTP exploit traffic. These are exploit and backdoor triggers, which the snort-G3 evidence policy kept crafted |
| 1091345 | T1176 browser extension exfil | crafted | crafted only | the refresh built no browser-extension lab |

The other batch-2 rules rest on cyberlab lab captures by their writers' own `# Evidence:` lines: the G1 flood rules (labs hping3-dos, http-dos) and the G2 rules other than TeamViewer. In this refresh they were only replayed against the new traces. They gave 0 alerts everywhere, including all benign traces. 1091102 also fires on the new loic/udp trace.

## 5. Checksum mode

Every lab trace fails Snort's checksum checks (captured with checksum offload), so the default `-k all` drops the packets and every rule gives 0 on the original traces (`NOTE profile original default(-k all)` in each `*-profiles.txt`). All verdicts above are with `-k none`; the checksum-bad and pcapng profile copies give the same verdicts as the originals in both modes. An evaluation on these traces must pass `-k none`.

## 6. Commands

On the DGX:

```bash
. ~/experiments/attack-us26-b2/bin/env.sh
W=~/experiments/attack-us26-b2/refresh/retest-snort; S=$SRG/skills/snort-rule-generator/scripts
L=~/experiments/attack-us26-b2/refresh/labs; G3=~/experiments/attack-us26-b2/rulegen/snort-G3/repo/labs
$S/snort.sh info
# screening matrix: all batch-2 rule files on every refresh trace (3 replays at a time)
bash $W/matrix.sh                                         # rules-orig/ (rev 1) -> matrix/,      matrix-counts.tsv
RULESDIR=rules-rev2 MOUT=matrix-rev2 bash $W/matrix.sh    # after the revision -> matrix-rev2/, matrix-rev2-counts.tsv
#   per trace: $S/snort.sh replay --rules $W/all.rules --pcap $L/<lab>/out/<mode>.pcap --out $W/matrix/<lab>-<mode> --checksum none
#              $S/snort.sh count --alerts $W/matrix/<lab>-<mode>/alert_json.txt
# per-rule gates (full lines in lab/shared/retest-snort/snort-gates.sh), e.g.
$S/test_rule.sh --rule $W/rules-work/1091306.tsts_lsm_session_enum.rules --sid 1091306 \
  --attack $G3/1091305.tsts_session_enum/out/attack-lsm.pcap --attack $L/samba-ad/out/qwinsta.pcap \
  --benign $G3/1091305.tsts_session_enum/out/benign.pcap --benign $G3/smb-benign.samba/out/benign-smb2.pcap \
  --benign $G3/smb-benign.samba/out/benign-smb1.pcap --benign $L/samba-ad/out/benign.pcap --benign $L/forced-auth/out/benign.pcap \
  --benign $G3/benign-noise/out/<7 attached scenarios>.pcap --extra $G3/benign-noise/out/smb.pcap \
  --benign $L/benign-noise/out/<7 attached scenarios>.pcap --extra $L/benign-noise/out/smb.pcap \
  --extra <G3 attack-legacy, samba-ad and forced-auth attack traces> --evidence $W/tests/1091306-rev2-full
$S/test_rule.sh --rule $W/rules-rev1/1091306.tsts_lsm_session_enum.rules --sid 1091306 \
  --attack $L/samba-ad/out/qwinsta.pcap --benign $L/samba-ad/out/benign.pcap --benign $L/forced-auth/out/benign.pcap \
  --evidence $W/tests/1091306-rev1-refresh                 # before: RESULT FAIL (0 alerts)
# capture profiles (pre-built by cyberlab in <lab>/out/profiles; benign-noise has none)
$S/test_rule.sh --rule ... --sid <sid> --attack $L/<lab>/out/<attack>.pcap --benign $L/<lab>/out/benign.pcap --profiles rule-test
# wire checks
docker run --rm --network none -v $L/samba-ad/out:/d:ro cyberlab/tools:local tshark -r /d/qwinsta.pcap -Y smb2 -T fields -e frame.number -e smb2.cmd -e smb2.filename -e smb2.nt_status
docker run --rm --network none -v $L/samba-ad/out:/d:ro cyberlab/tools:local tshark -r /d/psexec.pcap -Y dcerpc.pkt_type==0 -T fields -e frame.number -e dcerpc.opnum
```

On the Mac (repo root):

```bash
python3 skills/snort-rule-generator/scripts/check_attack_signal.py --report examples/2026-12-05-attack-us26-batch2/rulegen/snort-refresh.md \
  --rule examples/2026-12-05-attack-us26-batch2/rules/1091305.T1033-System_Owner-DCERPC.rules
uv run --locked pytest -q tests/test_attack_signal.py
```

## 7. Files

- Revised: `rules/1091305.T1033-System_Owner-DCERPC.rules` (1091306 block only).
- Tested rule file for 1091306 rev 2 (the per-sid copy the gates ran on, sha256 46127fb49b39…; same `alert` line as the bundle): `lab/shared/retest-snort/1091306.tsts_lsm_session_enum.rev2.rules`.
- Logs (no pcaps): `lab/shared/retest-snort/` — `<sid>-refresh.txt`, `<sid>-profiles.txt`, `1091306-rev1-refresh.txt` (before), `1091306-rev2-refresh.txt`, `1091306-rev2-full.txt` (+ `.summary.txt` with the sha256 of rule and pcaps), `matrix-counts.tsv`, `matrix-rev2-counts.tsv`, `engine-info.txt`, `snort-matrix.sh`, `snort-gates.sh`.
- DGX: `~/experiments/attack-us26-b2/refresh/retest-snort/` (rules-orig, rules-rev1, rules-work, rules-rev2, matrix*/ with alert_json.txt, tests/ evidence dirs).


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

| sid | wan-stock | wan-fixed | wan-fixed-smb1 | wan-random (--extra) | wan-benign | old benign | 7 benign-noise | smb (--extra) | result |
|---|---|---|---|---|---|---|---|---|---|
| 1091335 | **1** | **1** | **1** | 0 | 0 | 0 | 0 | 0 | **RESULT PASS**. `--profiles rule-test`: PASS with -k none on the checksum-bad and pcapng copies. |

- 1091335 is direction-free (`any [139,445] -> any any`, keyed on the server's CHALLENGE), so the private -> outside addressing does not change its verdict. The new evidence is the AA x8 branch, which now fires on the stock `smbserver.py`.
- In Snort's default `-k all` mode the original lab traces give 0. This is expected: the lab traces carry the Docker veth's unfinished checksums, the same as every other lab trace. The harness and the evaluation use -k none.
- Commands (DGX): `bash ~/experiments/attack-us26-b2/refresh/fa-wan-retest.sh`, which runs `skills/snort-rule-generator/scripts/test_rule.sh --rule rules/1091335.T1187-Forced_Authentication-SMB1.rules --sid 1091335 ...`. Logs: `lab/shared/retest-fa-wan/logs/snort-1091335-*.log`.
