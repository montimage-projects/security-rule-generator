# ATTACK-US26 batch 2 (issue #91): Suricata re-test on the Linux-only real-protocol traces

- **Date:** 2026-12-06 (refresh for PR #130).
- **Engine:** Suricata **7.0.17**, `INFO image jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51 0b51818c4e0a 7.0.17` (`suricata.sh info`, arm64). Every replay used checksum mode **none** (`-k none`, the `suricata.sh replay` default). The `--profiles rule-test` runs also compare Suricata's default `checksum-checks: auto`.
- **Skill:** `suricata-rule-generator` (`test_rule.sh`, `suricata.sh`, `check_attack_signal.py`), from the DGX writers' clone `~/workspace/montimage-projects/srg-attack-us26-b2` (main f0f4c4d).
- **Host:** DGX Spark (`dgx-spark-remote`, Ubuntu 24.04 arm64, Docker 29.2.1). At most 3 containers of this run were up at once. Work dir: `~/experiments/attack-us26-b2/refresh/retest-suricata/`.
- **Traces:** the shared refresh labs `lab/shared/` (README.md, MANIFEST.tsv). They were built with cyberlab v1.8.0 @123cef8 on the DGX. Tests read them in place from `~/experiments/attack-us26-b2/refresh/labs/<lab>/out/`, which holds `verify.json` and `profiles/`. The pcaps are byte-identical to `refresh/traces/`, and every sha256 matches MANIFEST.tsv: `test_rule.sh` checked provenance and verify.json for each trace.
- **Era and tool versions** (from each trace's `provenance.json`): **impacket 0.12.0** (pip, released 2024-05) and **Samba 4.19.5** (Ubuntu 24.04 AD DC; Debian 12 smbclient/smbd in forced-auth). Both fall inside the US26 collection window, 2024-01..2026-05. The `loic` and `benign-noise` traces come from cyberlab's built-in templates. `loic` is a clean-room reimplementation of LOIC's wire behaviour, not the Windows tool.
- **Fairness:** only lab traces were used. No dataset pcap, US26 capture or CSE-CIC-IDS2018 data was opened or used for tuning.
- Logs (no pcaps) are in `lab/shared/retest-suricata/`:
  - `gates.sh`/`gates.txt`: every `test_rule.sh` run and its RESULT line.
  - `evidence/<run>.out` and `<run>.summary.txt`: all check lines.
  - `matrix.sh`, `matrix-orig.txt` and `matrix-final.txt`: all rules on all traces.
  - `diag.txt` and `diag/`: the forced-auth address diagnostic.
  - `rules-tested/`: the per-rule file of the revised rule.

## Summary

| Technique | Rule(s) | Real trace | Alerts | Verdict |
|---|---|---|---|---|
| T1003.006 DCSync | 1092360 | samba-ad/dcsync | 1 | **PASS**: detected on real traffic |
| T1033 qwinsta/quser | 1092371 | samba-ad/qwinsta | rev 1: 0 → rev 2: 1 | **REVISED** (rev 2), RESULT PASS |
| T1033 (legacy pipe) | 1092370 | none (impacket tstool uses LSM_API_service) | 0 | crafted-only |
| T1569.002 PsExec/SVCCTL | 1092350, 1092351 | samba-ad/psexec | 2, 3 | **PASS** |
| T1482 trust discovery | 1092390 | samba-ad/trust-discovery | 1 (cleartext bind) | **PASS**; the sealed GSSAPI search is missed by design |
| T1187 forced auth | 1092380, 1092381 | forced-auth/fixed-challenge(-smb1), random-challenge | 0 | **NOT DETECTED**: the lab topology has no RFC 1918 → outside path; no revision (see below) |
| T1498.001 LOIC UDP | 1092102, 1092103 | loic/udp | 200, 200 | **PASS** |
| benign | all 55 rules | samba-ad/benign, forced-auth/benign, loic/benign | 0 | **PASS** |
| default benign set | all 55 rules | benign-noise (8 scenarios) | 0 (400 included pairs, 40 excluded pairs) | **PASS** |

One rule was revised: **1092371 rev 1 → rev 2**. All other batch-2 Suricata rules are unchanged at rev 1.

## Targeted re-test (step 1)

Each rule was tested with `test_rule.sh`:
- `--attack`: the real trace.
- `--benign`: the lab's benign trace, the lab's other modes that do not carry the rule's marker, and the attached default-benign-set scenarios.
- `--extra`: the excluded scenarios and the non-gating attack variants.

Variables were the defaults (`HOME_NET=any EXTERNAL_NET=any`, the #91 harness lane) unless a row says otherwise.

The gates used the per-rule files: G3's `repo/rules/<sid>.*.rules`, the G1 delivery files, and the revised `rules-tested/` copy. `test_rule.sh` accepts one alerting rule per file, and some delivery files hold two. The co-loaded matrix on the delivery files (`matrix-orig.txt`, `matrix-final.txt`) gave the same per-sid counts on every trace. Every `-prof` run adds `--profiles rule-test` on the lab traces (checksum-bad and pcapng copies from `out/profiles/`).

### T1003.006 DCSync: 1092360 (helper 1092361)

| Run | Trace | Alerts for 1092360 | Verdict |
|---|---|---|---|
| 1092360-real | samba-ad/dcsync.pcap (attack) | 1 (pcap_cnt 123, TCP 49153 → the drsuapi endpoint, app_proto dcerpc) | PASS |
| | samba-ad/benign, psexec, qwinsta, trust-discovery, share-removal | 0 each | PASS |
| | benign-noise, all 8 scenarios attached | 0 each | PASS |
| | samba-ad/dcsync-nopriv.pcap (extra) | 0 | expected: the integrity-level bind is on the wire, but Samba refuses unsealed GetNCChanges, so no opnum 3 is sent |
| 1092360-prof | dcsync + benign, checksum-bad and pcapng | same verdicts with `-k none` | PASS. NOTE: 0 alerts in Suricata's default `checksum-checks: auto` (captured checksums are offloaded) |

**RESULT PASS** for both runs. On real impacket 0.12.0 traffic, the request carrying opnum 3 is sealed at RPC auth level 6 (packet privacy). The opnum sits in the cleartext PDU header, so the raw-byte rule matches it. The EPM ept_map requests on TCP 135 also use opnum 3. They do not fire: the bind flowbit belongs to the drsuapi flow. G3's packet-privacy design, written from crafted traces, holds on real traffic.

### T1033 qwinsta/quser: 1092371 (revised) and 1092370

| Run | Trace | Alerts | Verdict |
|---|---|---|---|
| 1092371-rev1-real | samba-ad/qwinsta.pcap (attack) | **0** | **FAIL**: `FAIL attack qwinsta.pcap: 0 alert(s) for sid 1092371` |
| 1092371-rev2-full | samba-ad/qwinsta.pcap (attack, lab capture) | 1 (SMB2 CREATE, TCP 445) | PASS |
| | G3 t1033-qwinsta/out/attack-lsm.pcap (original attack, crafted) | 1 | PASS |
| | samba-ad/benign, dcsync, dcsync-nopriv, psexec, trust-discovery, share-removal | 0 each | PASS |
| | G3 t1033-qwinsta benign + attack-legacy, G3 t1569-psexec attack + benign (original benign set) | 0 each | PASS |
| | benign-noise: 7 attached | 0 each | PASS |
| | benign-noise smb (excluded: SMB row, extra) | 0 | informational |
| 1092371-rev2-full-defaultvars | the same traces with `HOME_NET=any` | the same counts | PASS |
| 1092371-rev2-prof | qwinsta, attack-lsm, samba-ad benign, G3 benign, attack-legacy: checksum-bad and pcapng | same verdicts with `-k none` | PASS. NOTE: default checksum mode gives 0 on qwinsta and on the checksum-bad attack-lsm |
| 1092370-real | G3 attack-legacy.pcap (crafted, the only trace with the legacy pipe) | 1 | PASS |
| | samba-ad/benign, qwinsta, dcsync, psexec, trust-discovery, share-removal + 7 attached scenarios | 0 each | PASS |

Why rev 1 missed: impacket 0.12.0 `tstool qwinsta` opens `\PIPE\LSM_API_service` (SMB2 CREATE, frame 35). Samba 4.19.5 answers STATUS_OBJECT_NAME_NOT_FOUND (0xc0000034, frame 37) because it has no TermSrv. So no DCERPC bind and no RpcOpenEnum (opnum 0) follow. Rev 1 required both, so the real tool request went unseen. See *Revisions*.

**1092370** (legacy `Ctx_WinStation_API_service`, RpcWinStationEnumerate) is not exercised by any real trace: impacket tstool goes through LSM_API_service. It stays at rev 1, **crafted-only**.

### T1569.002 PsExec/SVCCTL: 1092350, 1092351

| Run | Trace | Alerts | Verdict |
|---|---|---|---|
| 1092350-real | samba-ad/psexec.pcap (attack) | 2 (the two RCreateServiceW, opnum 12, requests; frames 49 and 85) | PASS |
| 1092351-real | samba-ad/psexec.pcap (attack) | 3 (UTF-16LE PSEXESVC in requests, frames 53, 127 and 165) | PASS |
| both | samba-ad/benign, dcsync, dcsync-nopriv, qwinsta, trust-discovery, share-removal | 0 each | PASS |
| both | benign-noise: 7 attached; smb excluded (extra) | 0 each; smb 0 | PASS |
| both -prof | psexec + benign, checksum-bad and pcapng | same verdicts with `-k none` | PASS. NOTE: default checksum mode gives 0 on psexec |

**RESULT PASS** (4 runs). Suricata's `dcerpc.iface`/`dcerpc.opnum` parse the real svcctl pipe as G3 expected. Samba refuses the create (ERROR_SERVICE_DOES_NOT_EXIST), but the request is the marker. The README and MANIFEST give "opnum 12/15": RCreateServiceW is **12** and ROpenSCManagerW is **15** (MS-SCMR). Opnum 16 (ROpenServiceW) also appears and does not fire. (Fixed 2026-12-06 in the shared README, MANIFEST and samba-ad lab files; samba-ad expect.json now checks opnum 12.)

### T1482 domain trust discovery: 1092390

| Run | Trace | Alerts | Verdict |
|---|---|---|---|
| 1092390-real | samba-ad/trust-discovery.pcap (attack) | 1 (TCP 389, the cleartext simple-bind search, frame 27) | PASS |
| | samba-ad/benign, dcsync, psexec, qwinsta, share-removal, dcsync-nopriv | 0 each | PASS |
| | benign-noise, all 8 scenarios attached | 0 each | PASS |
| 1092390-prof | trust-discovery + benign | same verdicts with `-k none` | PASS. NOTE: default checksum mode gives 0 |

Cleartext vs sealed: `frame contains "trustedDomain"` matches exactly **one** frame in the trace, the cleartext simple-bind search, and that frame is the alert. The SASL GSSAPI sign+seal search with the same filter is encrypted on the wire and is **not** detected. That limit is already stated in the rule header ("Blind to SASL-sealed LDAP"). It is not a revision. impacket GetADUsers searches users, not trusts, and correctly does not fire.

### T1187 forced authentication: 1092380 (SMB2), 1092381 (SMB1)

| Run | Trace | Alerts | Verdict |
|---|---|---|---|
| 1092380-real | forced-auth/fixed-challenge.pcap (attack) | **0** | FAIL (expected: topology) |
| | forced-auth/benign; 7 scenarios attached | 0 each | PASS |
| | random-challenge, fixed-challenge-smb1, benign-noise smb (extra) | 0, 0, 0 | informational |
| 1092381-real | forced-auth/fixed-challenge-smb1.pcap (attack) | **0** | FAIL (expected: topology) |
| | forced-auth/benign; 7 scenarios attached | 0 each | PASS |
| | random-challenge, fixed-challenge, benign-noise smb (extra) | 0, 0, 0 | informational |
| 1092380-orig+newbenign | G3 attack-smb2.pcap (original, crafted) | 1 | PASS |
| | G3 benign-smb2, forced-auth/benign, 7 attached scenarios | 0 each | PASS |
| 1092381-orig+newbenign | G3 attack-smb1.pcap (original, crafted) | 1 | PASS |
| | G3 benign-smb1, forced-auth/benign, 7 attached scenarios | 0 each | PASS |
| diagnostic (`diag.txt`) | scratch copies with the header `alert smb any any -> any any` | 1092380: fixed 1, random 1, **benign 1**, smb1 0. 1092381: smb1 1, others 0 | framing confirmed |

Why both miss:
- Rules 1092380/1092381 fire only on NTLMSSP_AUTH sent from an RFC 1918 address to a non-RFC 1918 address (`[10/8,172.16/12,192.168/16] -> ![...]`).
- The forced-auth lab puts the victim client (192.0.2.32) and the rogue server (192.0.2.10) both in TEST-NET-1. Neither side is RFC 1918, so the rules' only discriminator, an internal client logging on to an outside server, does not exist in this lab.
- The lab's benign trace uses the same two addresses for a normal logon. Any address relaxation that makes the attack fire also fires on benign, as the diagnostic shows.
- The rules ignore the server challenge entirely. The only feature that separates attack from benign here is the fixed challenge 1122334455667788. That is a different signal: it belongs to MMT 362, the challenge-keyed rule.

Results and decisions:
- **No revision.** This is not a minimal change to these rules. A fixed-challenge Suricata rule would be a new sid, flagged as a follow-up below.
- **Random challenge:** fixed-challenge rules are expected to miss random-challenge. That does not apply to 1092380/1092381, which do not key on the challenge: with the address filter removed, 1092380 fires on random-challenge (1) exactly as on fixed-challenge (1). Detecting random-challenge forced authentication depends only on topology, outbound SMB logon to an outside server.
- **What the real traces did prove:** the NTLMSSP_AUTH content match works on real smbclient 4.19.5 traffic in both framings, SMB2 (1092380) and SMB1 SESSION_SETUP_ANDX `|ff|SMB|73|` (1092381). That framing was G3's UNTESTED concern on crafted traces. Detection on real traffic still depends on the address condition and stays **crafted-only** (G3 lab, 198.51.100.66 as the outside server).

### T1498.001 LOIC: 1092102 (UDP1), 1092103 (UDP2), and what fires on loic tcp/http

| Run | Trace | Alerts | Verdict |
|---|---|---|---|
| 1092102-real / 1092103-real | loic/udp.pcap (attack, 200 datagrams in 2.05 s) | 200 / 200 | PASS |
| | loic/benign.pcap; benign-noise, all 8 attached | 0 each | PASS |
| | loic/tcp.pcap, loic/http.pcap (extra) | 0 / 0 | informational: both rules are `alert udp` |
| 1092102-prof / 1092103-prof | udp + benign, checksum-bad and pcapng | same verdicts in both checksum modes | PASS |

All 55 batch-2 rules co-loaded (matrix):
- **loic/tcp** (960 frames, 120 connections in 3.6 s) and **loic/http** (1200 frames in 3.7 s): **no batch-2 Suricata rule fires**. The LOIC signature rules are UDP-only. The TCP/HTTP flood rules key on spoofed SYN rates (1092107/1092108) or GoldenEye/HULK headers (1092115/1092116), which this reimplementation does not produce.
- **loic/udp:** **1092101** (hping3 UDP flood rate, 150 datagrams in 2 s by_dst) gives 0. The 200 datagrams are spread over 2.05 s, just under the rate. 1092101 targets the hping3 capture, not LOIC, so this is informational.

## Benign side (step 1)

Co-loaded run of all batch-2 Suricata rules (`matrix-orig.txt`; `matrix-final.txt` after the revision):
- `samba-ad/benign.pcap`, `forced-auth/benign.pcap` and `loic/benign.pcap`: **0 alerts** from every rule.
- `samba-ad/share-removal.pcap` and `samba-ad/dcsync-nopriv.pcap`: also 0.

The per-rule `test_rule.sh` runs above repeat this for the targeted rules, gated (`PASS benign ... 0 alerts`).

## Default benign set (step 2)

How it was run:
- All 55 alerting batch-2 rules (plus their noalert helpers) were replayed together on each of the 8 `benign-noise` traces, twice: with `HOME_NET=any` (the harness lane) and with `HOME_NET=198.51.100.160/28` (the skill's pinned scenario network).
- Before the revision: 61 rules loaded. After: 60, because helper 1092373 is gone. `suricata.sh lint` passed both times (`PASS lint 60 rule(s) loaded, 0 failed`).
- Co-loading is sound here: every sid gave 0, and no flowbit name is shared between files.

How the exclusion table was applied:
- Exclusions follow `skills/suricata-rule-generator/references/lab-traffic.md` (*Default benign set*).
- `tls-retry-reset-nat` has no row in that table. It takes cyberlab's row (`references/mission.md`: "reset bursts: port scans (T1046) and RST-based DoS"), the same exclusions as `tls-retry-reset`.
- The table was applied by rule class. Compared with G1's writing-time lists (`suricata-G1/test{1,2,3}.sh`), there is one difference: G1 attached win-keepalive to 1092110 (slowhttptest), and this run excludes it under the "slow HTTP" row. G2 and G3 never ran the benign-noise set.
- The count is 0 either way, so the verdict is the same.

Result: **400 included pairs, all 0 alerts. 40 excluded pairs, all 0 alerts (informational). The two HOME_NET settings give identical counts.** This was the first time G3's rules (1092301-1092390) met the benign-noise set: G3 could not attach it at writing time.

| sid | rule (technique, signal) | included scenarios | excluded scenarios (extra) | verdict |
|---|---|---|---|---|
| 1092101 | T1498.001 UDP flood rate (hping3) | 8 (0 alerts) | none | PASS |
| 1092102 | T1498.001 LOIC UDP signature | 8 (0 alerts) | none | PASS |
| 1092103 | T1498.001 LOIC UDP signature | 8 (0 alerts) | none | PASS |
| 1092104 | T1498.002 DNS reflection rate | 7 (0 alerts) | dns (0 alerts, informational) | PASS |
| 1092105 | T1498.002 Fraggle chargen UDP flood | 8 (0 alerts) | none | PASS |
| 1092106 | T1498.002 Smurf ICMP flood | 8 (0 alerts) | none | PASS |
| 1092107 | T1499.001 SYN flood (spoofed, Metasploit) | 5 (0 alerts) | tls-retry-reset, browser-cdn-burst, tls-retry-reset-nat (0 alerts, informational) | PASS |
| 1092108 | T1499.001 SYN flood (hping3) | 5 (0 alerts) | tls-retry-reset, browser-cdn-burst, tls-retry-reset-nat (0 alerts, informational) | PASS |
| 1092109 | T1499.001 LAND | 8 (0 alerts) | none | PASS |
| 1092110 | T1499.002 slowhttptest (slow HTTP) | 7 (0 alerts) | win-keepalive (0 alerts, informational) | PASS |
| 1092111 | T1499.002 Slowloris | 7 (0 alerts) | win-keepalive (0 alerts, informational) | PASS |
| 1092112 | T1499.002 DHCP starvation | 8 (0 alerts) | none | PASS |
| 1092113 | T1499.002 SYN-ACK reflection flood | 5 (0 alerts) | tls-retry-reset, browser-cdn-burst, tls-retry-reset-nat (0 alerts, informational) | PASS |
| 1092114 | T1499.002 RST flood | 6 (0 alerts) | tls-retry-reset, tls-retry-reset-nat (0 alerts, informational) | PASS |
| 1092115 | T1499.003 GoldenEye HTTP flood | 7 (0 alerts) | browser-cdn-burst (0 alerts, informational) | PASS |
| 1092116 | T1499.003 HULK HTTP flood | 7 (0 alerts) | browser-cdn-burst (0 alerts, informational) | PASS |
| 1092201 | T1048.003 Caldera FTP exfil name | 8 (0 alerts) | none | PASS |
| 1092203 | T1048.003 ICMP exfil data | 8 (0 alerts) | none | PASS |
| 1092205 | T1071.004 dnscat2 query prefix | 7 (0 alerts) | dns (0 alerts, informational) | PASS |
| 1092206 | T1071.004 dnscat2 hex queries | 7 (0 alerts) | dns (0 alerts, informational) | PASS |
| 1092207 | T1133 OpenVPN UDP session start | 8 (0 alerts) | none | PASS |
| 1092208 | T1133 OpenVPN TCP session start | 8 (0 alerts) | none | PASS |
| 1092209 | T1205.001 knockd port-knock burst | 5 (0 alerts) | tls-retry-reset, internet-scan, tls-retry-reset-nat (0 alerts, informational) | PASS |
| 1092212 | T1219 TeamViewer TCP 5938 | 8 (0 alerts) | none | PASS |
| 1092213 | T1219 TeamViewer UDP 5938 | 8 (0 alerts) | none | PASS |
| 1092214 | T1557.003 DHCPig DISCOVER | 8 (0 alerts) | none | PASS |
| 1092215 | T1565.002 dnschef spoofed DNS answer | 7 (0 alerts) | dns (0 alerts, informational) | PASS |
| 1092216 | T1571 SSH on non-standard port | 8 (0 alerts) | none | PASS |
| 1092217 | T1595.002 Nmap NSE User-Agent | 7 (0 alerts) | internet-scan (0 alerts, informational) | PASS |
| 1092218 | T1595.002 Nmap NSE 404 probe URI | 7 (0 alerts) | internet-scan (0 alerts, informational) | PASS |
| 1092219 | T1595.003 DIRB calibration request | 7 (0 alerts) | internet-scan (0 alerts, informational) | PASS |
| 1092220 | T1595.003 DIRB User-Agent burst | 7 (0 alerts) | internet-scan (0 alerts, informational) | PASS |
| 1092221 | T1595.003 gobuster User-Agent | 7 (0 alerts) | internet-scan (0 alerts, informational) | PASS |
| 1092222 | T1595.003 HTTP 404 burst (DIRB) | 6 (0 alerts) | browser-cdn-burst, internet-scan (0 alerts, informational) | PASS |
| 1092223 | T1595.003 HTTP 404 burst (gobuster) | 6 (0 alerts) | browser-cdn-burst, internet-scan (0 alerts, informational) | PASS |
| 1092301 | T1586.001 Hydra User-Agent | 8 (0 alerts) | none | PASS |
| 1092302 | T1586.001 HTTP login POST rate | 8 (0 alerts) | none | PASS |
| 1092310 | T1176 extension history upload | 8 (0 alerts) | none | PASS |
| 1092311 | T1176 extension cookie/credential upload | 8 (0 alerts) | none | PASS |
| 1092312 | T1176 extension order poll | 8 (0 alerts) | none | PASS |
| 1092320 | T1204.001 Wget PE/ELF download | 8 (0 alerts) | none | PASS |
| 1092330 | T1210 vsftpd 2.3.4 backdoor trigger | 8 (0 alerts) | none | PASS |
| 1092331 | T1210 ProFTPD 1.3.3c backdoor trigger | 8 (0 alerts) | none | PASS |
| 1092332 | T1210 ProFTPD mod_copy | 8 (0 alerts) | none | PASS |
| 1092340 | T1210 MS17-010 NT_TRANSACT FEA | 7 (0 alerts) | smb (0 alerts, informational) | PASS |
| 1092341 | T1210 MS17-010 PeekNamedPipe FID 0 | 7 (0 alerts) | smb (0 alerts, informational) | PASS |
| 1092342 | T1210 MS17-010 DoublePulsar TRANS2 | 7 (0 alerts) | smb (0 alerts, informational) | PASS |
| 1092350 | T1569.002 svcctl RCreateService | 7 (0 alerts) | smb (0 alerts, informational) | PASS |
| 1092351 | T1569.002 PSEXESVC name | 7 (0 alerts) | smb (0 alerts, informational) | PASS |
| 1092360 | T1003.006 DRSUAPI GetNCChanges | 8 (0 alerts) | none | PASS |
| 1092370 | T1033 TSTS legacy RpcWinStationEnumerate | 7 (0 alerts) | smb (0 alerts, informational) | PASS |
| 1092371 | T1033 TSTS LSM_API_service pipe open (rev 2) | 7 (0 alerts) | smb (0 alerts, informational) | PASS |
| 1092380 | T1187 SMB2 NTLM auth to outside | 7 (0 alerts) | smb (0 alerts, informational) | PASS |
| 1092381 | T1187 SMB1 NTLM auth to outside | 7 (0 alerts) | smb (0 alerts, informational) | PASS |
| 1092390 | T1482 LDAP trustedDomain search | 8 (0 alerts) | none | PASS |

## Revisions (step 3)

### 1092371: rev 1 → rev 2 (file `rules-suricata/1092370.T1033-System_Owner-DCERPC.rules`)

Why: rev 1 missed the real attack traffic it targets.
- impacket 0.12.0 `tstool qwinsta` against Samba 4.19.5 sends the SMB2 CREATE for `LSM_API_service`.
- The server refuses it, so the bind and RpcOpenEnum that rev 1 required never appear.
- The pipe open comes before the bind on a Windows target as well. Rev 2 therefore still covers every case rev 1 covered on that pipe, and adds the refused attempt.

Before (rev 1; helper 1092373 plus the rule):
```
alert smb any any -> any any (msg:"ATTACK-US26 T1033 helper: DCERPC bind to MS-TSTS TermSrvEnumeration"; flow:established,to_server; content:"|05 00 0b|"; content:"|d0 3f 14 88 8d c2 2b 4b 8f ef 8d 88 2f 6a 93 90|"; distance:29; within:120; flowbits:set,g3.tsts.enum; flowbits:noalert; sid:1092373; rev:1;)
alert smb any any -> any any (msg:"ATTACK-US26 T1033 Remote session enumeration (MS-TSTS TermSrvEnumeration RpcOpenEnum)"; flow:established,to_server; flowbits:isset,g3.tsts.enum; content:"|05 00 00|"; content:"|10 00 00 00|"; distance:1; within:4; content:"|00 00|"; distance:14; within:2; classtype:attempted-recon; reference:url,attack.mitre.org/techniques/T1033/; reference:url,capec.mitre.org/data/definitions/577.html; metadata:mitre_technique_id T1033; sid:1092371; rev:1;)
```
After (rev 2; no helper):
```
alert smb any any -> any any (msg:"ATTACK-US26 T1033 Remote session enumeration (MS-TSTS TermSrvEnumeration pipe LSM_API_service open, qwinsta/quser)"; flow:established,to_server; content:"L|00|S|00|M|00|_|00|A|00|P|00|I|00|_|00|s|00|e|00|r|00|v|00|i|00|c|00|e|00|"; nocase; fast_pattern; classtype:attempted-recon; reference:url,attack.mitre.org/techniques/T1033/; reference:url,capec.mitre.org/data/definitions/577.html; metadata:mitre_technique_id T1033; sid:1092371; rev:2;)
```

Design notes:
- **Helper 1092373 removed.** Its flowbit would have been set but never checked, which `suricata.sh lint` rejects. sid 1092373 is retired.
- **`smb.named_pipe` was tried first.** A candidate with `smb.named_pipe; content:"LSM_API_service"` gave 0 on both qwinsta and the crafted attack-lsm. Suricata 7.0.17 leaves that buffer empty for this pipe, so the rule stays a raw UTF-16LE match, like 1092351.
- **Header.** The Attack/Signal/Sources/References/Thresholds/Evidence lines were rewritten for the new signal. Thresholds now records the rev 1 → rev 2 change, its reason and the look-alikes.
- **Same message in the per-rule file.** The per-rule copy that was tested is `lab/shared/retest-suricata/rules-tested/1092371.tsts_lsm_session_enumeration.rules`.
- **1092370 unchanged** (rev 1).

Full test of rev 2:
- The original G3 lab traces, the new traces and the default benign set: `1092371-rev2-full` **RESULT PASS**, `-defaultvars` **RESULT PASS**.
- Capture profiles: `1092371-rev2-prof` **RESULT PASS**.
- Header check: `check_attack_signal.py` **RESULT PASS** (command below).

No other rule was revised:
- No rule fired on an included benign trace.
- The only other real-traffic misses are 1092380/1092381 (topology; no minimal fix, see above) and 1092101 (not a LOIC rule).

## What stays crafted-only

- **EternalBlue, 1092340-1092342 (T1210 SMB1).** The refresh deliberately contains no exploit traffic: MS17-010 trigger bytes are exploit code, and no safe real-tool lab exists. These rules keep G3's crafted evidence only. The fixed-offset SMB1 framing remains UNTESTED on real traffic.
- **TeamViewer, 1092212/1092213 (T1219).** G2 proved these rules only on crafted (synthetic) traces (`rulegen/suricata-G2.md`: "`cyberlab craft` for TeamViewer"). The refresh built no TeamViewer lab: the README and MANIFEST list none, and TeamViewer is a proprietary Windows/macOS client with no open-source Linux implementation of its protocol. The rules were not re-tested here, and G2's crafted evidence stands.
- **1092370 (T1033 legacy Ctx_WinStation_API_service).** Real impacket tstool uses LSM_API_service. No Linux tool produced the legacy pipe.
- **1092380/1092381 (T1187).** The alerting path (RFC 1918 client → outside server) exists only in G3's crafted lab. The real traces confirm the NTLMSSP_AUTH framing only (diagnostic).
- **1092360 vs DC-to-DC replication.** The benign look-alike was not built: a second replicating DC was out of scope for this refresh (README). The rule header's allow-list advice stands.

## Follow-up (not done here)

- A Suricata rule keyed on the fixed NTLM server challenge `1122334455667788` would catch the forced-auth fixed-challenge traces regardless of topology, and stay silent on random-challenge and benign. It would be a new sid next to 1092380/1092381, not a revision of them.
- Done after the re-evaluation: sid 1092382, see *Added rule 1092382* at the end.

## Exact commands (DGX)

```bash
. ~/experiments/attack-us26-b2/bin/env.sh
W=~/experiments/attack-us26-b2/refresh/retest-suricata; S=$SRG/skills/suricata-rule-generator/scripts
L=~/experiments/attack-us26-b2/refresh/labs; G=~/experiments/attack-us26-b2/rulegen/suricata-G3/repo/labs
$S/suricata.sh info
# rules-orig/ = rules-suricata/*.rules as delivered; rules-pertest/ = G3 per-rule files + G1 1092102/1092103;
# rules-rev/ = revised delivery file + revised per-rule file; rules-final/ = rules-orig with the revised delivery file
bash $W/matrix.sh                                     # all rules co-loaded on all 23 traces (benign-noise also with HOME_NET=198.51.100.160/28) -> matrix-orig.txt
RULES=$W/rules-final TAG=final bash $W/matrix.sh      # -> matrix-final.txt
bash $W/gates.sh                                      # every test_rule.sh run -> gates.txt, evidence/<run>.out
# example (the revised rule, full test):
$S/test_rule.sh --rule $W/rules-rev/1092371.tsts_lsm_session_enumeration.rules --sid 1092371 \
  --attack $L/samba-ad/out/qwinsta.pcap --attack $G/t1033-qwinsta/out/attack-lsm.pcap \
  --benign $L/samba-ad/out/benign.pcap --benign $L/samba-ad/out/{dcsync,dcsync-nopriv,psexec,trust-discovery,share-removal}.pcap \
  --benign $G/t1033-qwinsta/out/{benign,attack-legacy}.pcap --benign $G/t1569-psexec/out/{attack,benign}.pcap \
  --benign $L/benign-noise/out/{win-keepalive,tls-retry-reset,browser-cdn-burst,dns,rdp,internet-scan,tls-retry-reset-nat}.pcap \
  --extra $L/benign-noise/out/smb.pcap \
  --var 'HOME_NET=[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]' --var EXTERNAL_NET=any --evidence $W/evidence/1092371-rev2-full
$S/suricata.sh lint --rules $W/rules-final            # PASS lint 60 rule(s) loaded, 0 failed
```

On the Mac host (repo root):
```bash
python3 skills/suricata-rule-generator/scripts/check_attack_signal.py \
  --report examples/2026-12-05-attack-us26-batch2/rulegen/suricata-refresh.md \
  --rule examples/2026-12-05-attack-us26-batch2/rules-suricata/1092370.T1033-System_Owner-DCERPC.rules \
  --rule examples/2026-12-05-attack-us26-batch2/lab/shared/retest-suricata/rules-tested/1092371.tsts_lsm_session_enumeration.rules
uv run --locked pytest -q tests/test_attack_signal.py
```
Results: `check_attack_signal.py` **RESULT PASS** (26 checks, `lab/shared/retest-suricata/check_attack_signal.txt`); `pytest -q tests/test_attack_signal.py` **93 passed**.

## How the attack works and how the rule detects it

### Rule 1092371 rev 2 (delivery file 1092370.T1033-System_Owner-DCERPC.rules, which also holds 1092370): remote session enumeration (T1033)

**Attack.** qwinsta and quser with /server:HOST, and impacket's tstool qwinsta, list the logon sessions of a remote Windows host. They connect over SMB to the IPC$ share and open the named pipe \PIPE\LSM_API_service. Then they bind the MS-TSTS TermSrvEnumeration interface (88143fd0-c28d-4b2b-8fef-8d882f6a9390) and call RpcOpenEnum and RpcGetEnumResult. An attacker uses the session list to find where privileged users are logged on.

**Signal.** SMB, client to server: the UTF-16LE pipe name "LSM_API_service" in the request that opens the pipe. That request is an SMB2 CREATE, or an SMB1 NT_CREATE_ANDX with Unicode names. It is sent before any DCERPC bind, and even when the server refuses it. In the refresh lab, impacket 0.12.0 sent it in frame 35, and Samba 4.19.5 answered STATUS_OBJECT_NAME_NOT_FOUND. The signal is distinctive because only Terminal Services session management opens this pipe from another host. File access, printing and the usual admin RPC pipes (svcctl, srvsvc, lsarpc, samr) use other names.

**Rule logic.** `alert smb` with `flow:established,to_server` and one raw content: the 30-byte UTF-16LE string, nocase, used as fast_pattern. There is no flowbit and no threshold, so each pipe-open request alerts once. The match is on raw bytes because Suricata 7.0.17 does not attach this pipe to `smb.named_pipe` and does not parse DCERPC on it (its DCERPC pipe list is fixed).

**Look-alikes.** Remote Desktop Services administration consoles and Task Manager-style session tools that manage another server's sessions open the same pipe. The rule cannot tell them apart from qwinsta, so allow-list known RDS management hosts. Normal SMB use is silent: the lab's benign Kerberos/SMB/LDAP trace, the psexec, dcsync and trust-discovery traces, and the 7 attached benign-noise scenarios all gave 0.

**Evasions.**
- The legacy interface on \PIPE\Ctx_WinStation_API_service (RpcWinStationEnumerate) avoids this pipe name. Sibling rule 1092370 covers it.
- SMB3 encryption hides the CREATE.
- Session enumeration through WMI (Win32_LogonSession) or through RDP itself does not use this pipe.
- An SMB1 client that sends ASCII names would not match the UTF-16LE string.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1033/ — System Owner/User Discovery
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/635a479c-7213-426f-b6be-ffbe381c6302 — MS-TSTS TermSrvEnumeration interface on the LSM_API_service pipe
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/4f5ff568-2887-4c50-8b36-38bb85170b58 — MS-TSTS named pipe and interface assignments
- Detection: none found — searched: the ET Open suricata-7.0.17 ruleset G3 downloaded on the DGX (`rulegen/suricata-G3/work/et/emerging.rules.tar.gz` and `enabled.rules`), grep for LSM_API, the UTF-16LE bytes and the TermSrvEnumeration UUID 88143fd0 on 2026-12-06, 0 rules; G3's research (2026-12-05) found no detection for the MS-TSTS interfaces

**References.**
- ATT&CK: T1033 https://attack.mitre.org/techniques/T1033/ — System Owner/User Discovery
- CAPEC: CAPEC-577 https://capec.mitre.org/data/definitions/577.html — Owner Footprinting
- CVE: none found — searched: the ATT&CK T1033 page, the MS-TSTS specification and the G3 CVE lookups (session enumeration is a feature, not a vulnerability)


### Rule 1092382 (delivery file 1092381.T1187-Forced_Authentication-SMB1.rules, which also holds 1092381): fixed NTLM server challenge of a capture server (T1187)

**Attack.** Forced authentication makes a victim open a UNC path (\\host\share) on a server the attacker controls, through a document, a shortcut, a link or a coercion call. Windows then logs on to that server with NTLM by itself. The capture server, impacket smbserver.py / SimpleSMBServer or Responder, keeps the NetNTLM response for offline cracking. Some tools hand out a fixed server challenge, so the responses can be cracked against tables precomputed for that challenge: impacket 0.12.0 SimpleSMBServer (stock smbserver.py) sends AA x8, impacket's SMBSERVER fallback sends "AAAAAAAA" (41 x8), and the old Responder.conf default and impacket's SMB1 code use 1122334455667788.

**Signal.** SMB, server to client: an NTLMSSP CHALLENGE message ("NTLMSSP" 0x00, MessageType 2) whose 8-byte ServerChallenge, at offset 24 of the message (MS-NLMP 2.2.1.2), is 11 22 33 44 55 66 77 88, AA x8 or 41 x8. It travels in the SMB2 SESSION_SETUP response or the SMB1 SESSION_SETUP_ANDX response (extended security). The signal is distinctive because Windows and Samba draw a random 64-bit nonce for every logon, so a constant challenge comes from a capture tool. The rule has no address condition, so it also fires when the capture server sits inside the network or when no address is RFC 1918, as in the original forced-auth traces (192.0.2.32 -> 192.0.2.10).

**Rule logic.** `alert smb any any -> any any` with `flow:established,to_client`. `content:"NTLMSSP|00 02 00 00 00|"` is the fast_pattern. A relative pcre, `/^[\s\S]{12}(?:\x11\x22\x33\x44\x55\x66\x77\x88|\xaa{8}|\x41{8})/R`, skips TargetNameFields and NegotiateFlags (12 bytes) and tests the ServerChallenge against the three values. There is no flowbit and no threshold. Each CHALLENGE message alerts once, which is once per NTLM logon: one alert per flow on every lab trace. The Snort G3 attack-smb2 trace holds two logons on two flows (two flow_ids) and gives 2 alerts. Suricata's SMB protocol detection is used rather than ports 139/445, so a capture server on another port still matches.

**Look-alikes.** A test or lab SMB server deliberately set to a fixed challenge, such as impacket used for a legitimate file share in a CI job, fires. Allow-list such hosts. Real Samba and Windows servers do not: the forced-auth benign and wan-benign traces (Samba smbd), the seven samba-ad modes (Samba 4.19.5 AD DC), smb-benign.samba, the benign-noise smb scenario and the crafted G3 SMB traces (challenge 1112131415161718) all gave 0. A random challenge that happens to equal one of the three values has a 3 in 2^64 chance per logon.

**Evasions.**
- Current Responder (Challenge = Random), ntlmrelayx and any capture server set to a random challenge, as in random-challenge and wan-random-challenge (0 alerts by design). Sibling 1092380/1092381 cover the outbound logon when it leaves an RFC 1918 network.
- Any other fixed value, set by impacket's `challenge` option or Responder's `Challenge =`.
- SMB1 without extended security: the 8-byte challenge sits in the NEGOTIATE response EncryptionKey and no NTLMSSP blob is sent. ET 2006417 covers that case on port 139.
- SMB3 encryption hides nothing here (the logon comes before encryption), but NTLM over HTTP (base64) or over LDAP/DCERPC is not inspected by this `alert smb` rule.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1187/ — Forced Authentication
- Attack: https://raw.githubusercontent.com/fortra/impacket/impacket_0_12_0/impacket/smbserver.py — impacket 0.12.0: SMB1 challenge 11 22 33 44 55 66 77 88, fallback b'A' * 8, SimpleSMBServer challenge "A" * 16 read as hex (AA x8)
- Attack: https://raw.githubusercontent.com/SpiderLabs/Responder/master/Responder.conf — old Responder default `Challenge = 1122334455667788` (current lgandx Responder uses Random)
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/801a4681-8809-4be9-ab0d-61dcfe762786 — MS-NLMP CHALLENGE_MESSAGE layout and the ServerChallenge nonce
- Detection: https://rules.evebox.org/pub/et/open/2051433 — ET MALWARE Impacket Framework Default SMB NTLMSSP Challenge (sid 2051433; matches AA x8 on SMB2 only, disabled in ET Open; found in the ET Open 7.0.17 tarball on the DGX on 2026-12-06, together with the enabled SMB1 LanMan rule 2006417)

**References.**
- ATT&CK: T1187 https://attack.mitre.org/techniques/T1187/ — Forced Authentication
- CAPEC: none found — searched: the ATT&CK T1187 page and the sibling rules 1092380/1092381 (no CAPEC pattern names forced NTLM authentication)
- CVE: none found — searched: the ATT&CK T1187 page and the impacket and Responder sources (a fixed challenge is a tool setting, not a vulnerability)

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

| sid | wan-stock | wan-fixed | wan-fixed-smb1 | wan-random | wan-benign | old benign | 7 benign-noise | smb (--extra) | result |
|---|---|---|---|---|---|---|---|---|---|
| 1092380 (SMB2) | **1** | **1** | 0 (--extra; SMB1 is 1092381) | **1** (attack: by design) | 0 | 0 | 0 | 0 | **RESULT PASS**; `--profiles rule-test` PASS (-k none) |
| 1092381 (SMB1) | 0 (--extra) | 0 (--extra) | **1** | 0 (--extra) | 0 | 0 | 0 | 0 | **RESULT PASS**; `--profiles rule-test` PASS (-k none) |

- **This is the first real-traffic positive for 1092380 and 1092381.** They need an RFC 1918 source and a non-RFC 1918 destination. The four original forced-auth traces have neither, so these rules could not fire on them, and the old `forced-auth/benign` (TEST-NET on both ends) is a vacuous negative for them. `wan-benign` (10.20.0.32 -> 10.20.0.20, a real Samba session) is the meaningful negative, and it gives 0.
- 1092380 fires on `wan-random-challenge` as designed: the rule keys on the AUTHENTICATE leaving the private network, not on the challenge value. It therefore covers current Responder (random challenge), which MMT 362 and Snort 1091335 do not.
- Suricata's default checksum mode (auto) gives 0 on the original lab traces, which carry the Docker veth's unfinished checksums. -k none is the harness and evaluation setting.
- Commands (DGX): `bash ~/experiments/attack-us26-b2/refresh/fa-wan-retest.sh`, which runs `skills/suricata-rule-generator/scripts/test_rule.sh --rule rules-suricata/1092380.T1187-Forced_Authentication-SMB2.rules --sid 1092380 ...` and the same for 1092381, without `--var` (HOME_NET = EXTERNAL_NET = any; the rules write the RFC 1918 ranges inline). Logs: `lab/shared/retest-fa-wan/logs/suricata-109238*.log`.

## Added rule 1092382 (fixed-challenge NTLM capture server, T1187)

Added 2026-12-06, after the re-evaluation, to close the follow-up above. 1092380/1092381 key on an outbound NTLMSSP_AUTH and cannot fire on the four original forced-auth traces. The new sid keys on the server challenge instead, the same signal as MMT 362 rev 2 and Snort 1091335, and has no address condition. It is a new sid; 1092380/1092381 are unchanged. The rule is in `rules-suricata/1092381.T1187-Forced_Authentication-SMB1.rules` (it covers both captures; the SMB2 file's header points to it). The seven-part explanation is under *How the attack works and how the rule detects it*, `### Rule 1092382`. Rule text:

```
alert smb any any -> any any (msg:"ATTACK-US26 T1187 SMB NTLM challenge with a fixed capture-tool server challenge (impacket smbserver, fixed-challenge Responder)"; flow:established,to_client; content:"NTLMSSP|00 02 00 00 00|"; fast_pattern; pcre:"/^[\s\S]{12}(?:\x11\x22\x33\x44\x55\x66\x77\x88|\xaa{8}|\x41{8})/R"; classtype:credential-theft; reference:url,attack.mitre.org/techniques/T1187/; metadata:mitre_technique_id T1187; sid:1092382; rev:1;)
```

Before the rule was written, a byte scan (`lab/shared/retest-1092382/scan.py`, same pattern) of the 321 cross-fire traces and the refresh labs found a fixed challenge in exactly 8 traces, all forced-auth attacks: the five forced-auth fixed/stock traces, Snort G3 1091335 attack-smb1/attack-smb2 (AA x8), and MMT G3 362.forced_auth.attack (41 x8, crafted). No benign trace carries one. The benign-noise `smb` scenario carries no NTLMSSP challenge at all.

### Lab tests (`test_rule.sh`, checksum mode none, HOME_NET = EXTERNAL_NET = any)

The rule was frozen on these results, before any CIC-IDS2018 or dataset pcap was replayed. Per-rule copy: `lab/shared/retest-1092382/rules-tested/1092382.ntlm_fixed_server_challenge.rules` (the rule line is byte-identical to the delivery file).

| Run | Trace | Alerts for 1092382 | Verdict |
|---|---|---|---|
| 1092382-full | forced-auth fixed-challenge, fixed-challenge-smb1, wan-fixed-challenge, wan-fixed-challenge-smb1 (1122334455667788), wan-stock-challenge (AA x8) (attack, lab capture) | 1 each | PASS |
| | Snort G3 1091335.ntlm_static_challenge attack-smb2 / attack-smb1 (attack, real impacket 0.12.0, AA x8) | 2 (two flows) / 1 | PASS |
| | forced-auth benign, wan-benign, random-challenge, wan-random-challenge | 0 each | PASS (random challenge: not covered by design) |
| | samba-ad benign, dcsync, dcsync-nopriv, psexec, qwinsta, trust-discovery, share-removal | 0 each | PASS |
| | benign-noise, all 8 scenarios, smb included | 0 each | PASS |
| | loic benign; suricata G2 benign and look-alike traces (14); suricata G3 benign traces (11) | 0 each | PASS |
| | G3 crafted SMB traces: t1003 attack, t1033 attack-legacy/attack-lsm, t1187 attack-smb1/attack-smb2, t1210-eternalblue attack-check/attack-exploit, t1569 attack; Snort G3 smb-benign.samba benign-smb1/benign-smb2 | 0 each | PASS |
| | --extra: MMT G3 362.forced_auth.attack (crafted, no provenance) | 2 | informational: 41 x8 value covered |
| | --extra: 362.forced_auth.benign, realtools.benign, loic udp/tcp/http | 0 each | informational |
| 1092382-prof | the 5 forced-auth attack traces + the 4 forced-auth benign/random traces, `--profiles rule-test` (checksum-bad, pcapng) | same verdicts with -k none | PASS. NOTE: 0 in Suricata's default `checksum-checks: auto` (Docker veth checksums) |
| 1092382-prof-g3 | Snort G3 attack-smb2/attack-smb1 + smb-benign.samba benign-smb2/benign-smb1, `--profiles rule-test` | same verdicts with -k none | PASS (same NOTE) |

**RESULT PASS** for all three runs: 7 attack checks, 55 + 4 + 2 benign checks, 58 profile checks, 0 FAIL (`lab/shared/retest-1092382/gates.txt`, `logs/`). `suricata.sh lint` on the regenerated `evidence/replay/suricata.rules`: `PASS lint 61 rule(s) loaded, 0 failed` (60 + 1092382).

### False positives and cross-capture check (sid 1092382 alone)

Replayed with the re-evaluation's scripts and settings (`fp_run.sh` + `fp_score.py`, `run_one.sh`, `run_all.sh`; Suricata 7.0.17, -k none, no --var), from a scratch bundle whose `evidence/replay/suricata.rules` holds only sid 1092382 (sha256 87725be5…). At most 3 engine containers ran at once.

| Set | Result |
|---|---|
| CSE-CIC-IDS2018 benign subset (204 captures, 40,637,634 packets, 0 failed) | **0 alerts, 0 FP flows** (FPR 0 one-way and bidirectional) |
| 6 published dataset pcaps | 0 alerts on each (all rc=0, same packet counts as eval2) |
| 321-trace cross-fire (264 batch-2 incl. the 28 shared, 57 pilot; all rc=0) | 8 traces fire, all forced-auth attacks: shared fixed-challenge 1, fixed-challenge-smb1 1, wan-fixed-challenge 1, wan-fixed-challenge-smb1 1, wan-stock-challenge 1; Snort G3 1091335 attack-smb2 2, attack-smb1 1; MMT G3 362.forced_auth.attack 2. 0 on every benign trace |

- **Combined Suricata FPR:** unchanged by construction. The full lane was not rerun: 1092382 alone adds no alert and no FP flow, and a full rerun would only show the `detection_filter` run-to-run variance (see `../evidence/refresh-diff.md`). The 2026-12-06 Suricata numbers stand: 39,522 FP flows, FPR 0.00927783.
- **Dataset detection:** unchanged (Suricata 3/6). No US26 pilot capture is a T1187 capture.
- The cross-fire hits match the byte scan exactly, and they are the same five shared forced-auth traces on which MMT 362 and Snort 1091335 fire, plus their own G3 traces.

### Commands

DGX (`ssh dgx-spark-remote`):
```bash
. ~/experiments/attack-us26-b2/bin/env.sh
W=~/experiments/attack-us26-b2/refresh/retest-1092382        # = lab/shared/retest-1092382
python3 -I $W/scan.py <pcaps...>                             # fixed-challenge byte scan
bash $W/gates.sh | tee $W/gates.txt                          # suricata.sh info + lint, the three test_rule.sh runs
#   e.g. $SRG/skills/suricata-rule-generator/scripts/test_rule.sh --rule $W/rules-tested/1092382.ntlm_fixed_server_challenge.rules --sid 1092382 \
#        --attack $FA/fixed-challenge.pcap ... --benign $FA/random-challenge.pcap ... --profiles rule-test --evidence $W/ev/1092382-prof
bash ~/experiments/attack-us26-b2/harness/eval1092382.sh     # = lab/shared/retest-1092382/eval/eval1092382.sh: fp_run.sh (PAR=3) + fp_score.py --rulesets suricata, cross-fire (-P 3), run_all.sh suricata (PAR=3)
```
Mac (repo root): `( cd examples/2026-12-05-attack-us26-batch2 && LC_ALL=C bash -c 'cat rules-suricata/*.rules > evidence/replay/suricata.rules' )` (the `reeval.sh` replay step; new sha256 5ffa3943…), then
```bash
python3 skills/suricata-rule-generator/scripts/check_attack_signal.py \
  --report examples/2026-12-05-attack-us26-batch2/rulegen/suricata-refresh.md \
  --rule examples/2026-12-05-attack-us26-batch2/rules-suricata/1092381.T1187-Forced_Authentication-SMB1.rules
uv run --locked pytest -q tests/test_attack_signal.py
```
`check_attack_signal.py` (report + delivery file): **RESULT PASS** (`lab/shared/retest-1092382/check_attack_signal.txt`); `pytest -q tests/test_attack_signal.py`: **93 passed**.

Outputs (counts only; per-capture FP output stays on the DGX in a 0700 dir): `lab/shared/retest-1092382/eval/` (`summary.csv`, `crossfire_hits.tsv`, `ds_counts.tsv`, `eval.log`).
