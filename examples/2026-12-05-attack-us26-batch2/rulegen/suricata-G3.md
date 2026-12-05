# ATTACK-US26 batch 2 (issue #91), writer suricata-G3: Suricata 7 rules

**Result: PARTIAL** — 20 detection rules (sids 1092301-1092390) plus 4 noalert helpers in `examples/2026-12-05-attack-us26-batch2/rules-suricata/`, one file per capture (11 files; T1070.005 has no rule and no file). Every rule ends `RESULT PASS` in the skill's `test_rule.sh` with `--profiles rule-test` (attack fires, every benign trace silent, cyberlab provenance and verify OK). **COMPLETE** for the 9 rules proven on lab captures (1092301, 1092302, 1092310-1092312, 1092320, 1092330-1092332); **PARTIAL** for the 11 rules proven only on crafted (synthetic) traces (1092340-1092342, 1092350, 1092351, 1092360, 1092370, 1092371, 1092380, 1092381, 1092390): their order (flowbit bind-then-request) and framing (fixed SMB1 offsets, packing) are UNTESTED on real tool traffic. Nothing was committed, pushed or filed.

- Engine: **Suricata 7.0.17** — `INFO image jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51 0b51818c4e0a 7.0.17` (`suricata.sh info`, arm64).
- Skill: `suricata-rule-generator` **1.9.0** (DGX copy `~/workspace/montimage-projects/srg-attack-us26-b2`, main f0f4c4d), run mode **unattended** (no push, PR, issue or git change).
- Test traces: `cyberlab` local checkout `~/experiments/attack-us26-b2/cyberlab` (commit 123cef8), session `suricata-G3`; tools image `cyberlab/tools:local` (TShark 4.2.5).
- Host: DGX Spark (`dgx-spark-remote`, Ubuntu 24.04 arm64, Docker 29.2.1). Work dir `~/experiments/attack-us26-b2/rulegen/suricata-G3/` (`work/` = $WORK, `repo/` = scratch rules repo $R with `rules/<sid>.<name>.rules` and `labs/`). Run date 2026-12-05.
- Rule variables: every `test_rule.sh` run used `HOME_NET=[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]`, `EXTERNAL_NET=any` (the ET lane of the committed #91 harness `run_one.sh`). The harness replays *our* Suricata rules with no `--var` (HOME_NET=any), so no rule depends on the variables: 1092380/1092381 write the RFC 1918 ranges literally, and the combined lint and the matrix were also run with the defaults.

## Fairness statement

- **Given:** the twelve capture names and their one-line metadata (technique, tactic, attack sentence, protocol, tool) from the task, and the DGX setup notes (images, recipe).
- **Looked at:** ATT&CK pages fetched with `fetch_intel.py` in this run (T1003, T1003.006, T1033, T1070, T1070.005, T1176, T1187, T1204, T1204.001, T1210, T1482, T1569, T1569.002, T1586, T1586.001, T1110, T1110.001, T1021.002), CVE-2011-2523, CVE-2015-3306, CVE-2010-4221, CVE-2017-0144, CAPEC-49/-150/-577/-698 and `--capec` lookups for every technique; tool sources (nigamaviral/Malicious-Browser-Extension and RaviNayyar/MaliciousBrowserExtension, sinnaj-r/NTLMssp-Extract, thc-hydra `hydra-http-form.c`/`hydra-http.c`, Metasploit `vsftpd_234_backdoor.rb`, `proftpd_133c_backdoor.rb`, `proftpd_modcopy_exec.rb`, `ms17_010_eternalblue.rb`, `smb_ms17_010.rb`); Microsoft docs (MS-TSTS standards assignments, TermSrvEnumeration, RpcWinStationEnumerate, qwinsta, trustedDomain class, ADSI binding with encryption); the GNU Wget manual; the Hack The Box PsExec write-up; a MS-DRSR DCSync write-up (blogs.redwan.work); public rule sets (ET Open suricata-7.0.3 and 7.0.17 tarballs, Stamus lateral ruleset, evebox pages for ET 2044665 and Stamus 3115102); Suricata 7.0.17 source `rust/src/smb/smb.rs`/`smb2.rs` (to explain a parser limit). For layout only: the pilot bundle `examples/2026-12-02-attack-us26/` (`rulegen/suricata.md`, rule headers, `evidence/scripts/run_one.sh` for the HOME_NET value).
- **Not touched:** nothing under `~/datasets/`, `~/experiments/attack-us26-b2/repro` or any other `~/experiments/attack-us26*/` path except this writer's work dir, the shared `bin/env.sh`, the shared cyberlab checkout `~/experiments/attack-us26-b2/cyberlab` (scripts and templates, read and run) and one `ls` of `~/experiments/attack-us26-b2/rulegen/` that showed the other writers' directory names (none was opened); no CSE-CIC-IDS2018 data, flow label or paper table. Other writers' `rulegen/` dirs were not opened. Every rule was tested only on traces generated in this run by cyberlab.
- Every ATT&CK id on a References line was confirmed by a page fetched in this run (`work/intel/<id>.txt` on the DGX).

## Results per capture

| Capture | Rule ids | Evidence provenance | Attack alerts | Benign alerts (traces) | Gate |
|---|---|---|---|---|---|
| T1003.006-OS_Credential_Dumping-DCERPC | 1092360 (helper 1092361) | crafted (synthetic): EPM + drsuapi bind with NTLMSSP privacy, 2 x GetNCChanges | 1 | 0 (DRSBind + DRSCrackNames; qwinsta, PsExec traces) | PASS (PARTIAL: crafted only, order/framing UNTESTED) |
| T1033-System_Owner-DCERPC | 1092370 (helper 1092372), 1092371 (helper 1092373) | crafted (synthetic): SMB2 pipes Ctx_WinStation_API_service / LSM_API_service | 1 / 1 | 0 (srvsvc, wkssvc; the other TSTS variant; PsExec traces) | PASS (PARTIAL: crafted only, order/framing UNTESTED) |
| T1070.005-Indicator_Removal-SMB | no rule (no file) | — | — | — | no signal (below) |
| T1176-Browser_Extensions-HTTP | 1092310, 1092311, 1092312 | lab capture (requests replayed from background.js vs nginx on 9200) | 2 / 2 / 1 | 0 (Elasticsearch/Kibana use; Hydra and Wget lab traces) | PASS (COMPLETE) |
| T1187-Forced_Authentication-SMB1 | 1092381 | crafted (synthetic): SMB1 NTLMSSP logon to 198.51.100.66 | 1 | 0 (same logon to 10.0.0.20; SMB2 attack; EternalBlue traces) | PASS (PARTIAL: crafted only, order/framing UNTESTED) |
| T1187-Forced_Authentication-SMB2 | 1092380 | crafted (synthetic): SMB2 NTLMSSP logon to 198.51.100.66 | 1 | 0 (same logon to 10.0.0.20; SMB1 attack; PsExec, qwinsta) | PASS (PARTIAL: crafted only, order/framing UNTESTED) |
| T1204.001-User_Execution-TCP | 1092320 (helper 1092321) | lab capture (real GNU Wget 1.21.3 vs nginx, ports 80 and 8080, inert PE/ELF) | 2 | 0 (Wget docs; browser-UA .exe download; other HTTP labs) | PASS (COMPLETE) |
| T1210-Exploitation_of_Remote_Services-FTP | 1092330, 1092331, 1092332 | lab capture (module trigger commands vs real patched ProFTPD) | 1 / 1 / 1 | 0 (normal FTP session with SITE CHMOD and HELP; the other modules) | PASS (COMPLETE, iteration 2) |
| T1210-Exploitation_of_Remote_Services-SMB | 1092340, 1092341, 1092342 | crafted (synthetic): SMB1 check, DoublePulsar knock, NT_TRANSACT/TRANS2_SECONDARY framing with zero data | 1 / 1 / 1 | 0 (RAP NetShareEnum, FIND_FIRST2, NOTIFY_CHANGE; SMB1 logon) | PASS (PARTIAL: crafted only, order/framing UNTESTED) |
| T1482-Domain_Trust_Discovery-LDAP | 1092390 | crafted (synthetic): LDAP simple bind + trustedDomain searches | 1 | 0 (user, domain, group searches) | PASS (PARTIAL: crafted only, order/framing UNTESTED) |
| T1569.002-System_Services-SVCCTL | 1092350, 1092351 | crafted (synthetic): ADMIN$ copy, svcctl Open/Create/Start, PSEXESVC pipes | 1 / 2 | 0 (sc-style service query; qwinsta, forced-auth benign) | PASS (PARTIAL: crafted only, order/framing UNTESTED) |
| T1586.001-Compromise_Accounts-HTTP | 1092301, 1092302 | lab capture (Hydra request-shape emulator vs nginx) | 31 / 15 | 0 (browser login and password change; T1176 and Wget lab traces) | PASS (COMPLETE) |

Totals: **20 alerting rules** + 4 noalert flowbit helpers (1092321, 1092361, 1092372, 1092373), all in sid range 1092301-1092399, rev 1. All 24 load together with the harness variables and with the defaults (`PASS lint 24 rule(s) loaded, 0 failed`), and each delivery file lints on its own. Rules in a capture file that shares a lab are cross-tested on the other traces of that lab as benign.

**Capture profiles** (`--profiles rule-test`): every profiled copy (`checksum-bad`, `pcapng`) gave the same verdict as the original with `-k none`. With Suricata's default `checksum-checks: auto` the lab-capture traces give 0 alerts (the captured TCP checksums are offloaded) and the crafted `checksum-bad` copies give 0: **run the evaluation with `-k none`** (the skill's `suricata.sh replay` default).

## No-signal list

- **T1070.005-Indicator_Removal-SMB (no rule).** `net use \\host\share /delete` (T1070.005 page) ends the connection with an SMB2 TREE_DISCONNECT, and LOGOFF when it was the last tree. Those requests carry only the tree and session ids: no share name, path, tool marker or field that differs from any client closing a share or an idle-timeout teardown. A rule on them would fire on all normal SMB teardown (high FPR) and a rule on the earlier TREE_CONNECT would detect the connection, not its removal. The only distinguishing evidence is on the host (command line, event logs).

## Global findings

1. **DCERPC inside SMB is parsed only for known pipe names.** Suricata 7.0.17 `get_service_for_guid` (rust/src/smb/smb.rs) treats a pipe as DCERPC only for svcctl, srvsvc, atsvc, lsarpc, samr, spoolss and winreg. `dcerpc.iface` therefore works for PsExec's svcctl (1092350) but never for qwinsta's `Ctx_WinStation_API_service` / `LSM_API_service` or for wkssvc; 1092370/1092371 match the bind UUID and request opnum bytes with flowbits instead.
2. **Authenticated DCERPC over TCP:** with a bind carrying an NTLMSSP auth trailer and an AUTH3, Suricata logged the drsuapi bind but did not match `dcerpc.iface` + `dcerpc.opnum` on later requests; the same trace without auth matched. DCSync always uses packet privacy, so 1092360 uses raw bytes (bind UUID flowbit, request opnum).
3. **FTP sessions that open with HELP or SITE are not classified as ftp** (`app_proto: failed`), so `alert ftp` never fired for the ProFTPD backdoor and mod_copy triggers (iteration 1). The three FTP rules are raw `alert tcp`.
4. **LDAP has no parser in 7.0.17**; 1092390 is raw TCP on 389/3268.
5. **HTTP is detected on TCP 9200 and 8080** without configuration (T1176 and T1204.001 lab captures).

## Lab method and files

- **Lab captures (real server, cyberlab `run`):** `t1586-hydra` and `t1176-extension` (stdlib client replaying the tool's requests against `nginx:1.27-alpine`), `t1204-wget` (real GNU Wget 1.21.3 from `debian:12-slim` against nginx on 80 and 8080, inert PE/ELF stand-ins), `t1210-ftp` (stdlib ftplib sending each Metasploit module's trigger command to cyberlab's ProFTPD victim, patched, so nothing is exploited).
- **Crafted (synthetic, cyberlab `craft --script gen.py`):** `t1003-dcsync`, `t1033-qwinsta`, `t1569-psexec`, `t1187-forced-auth`, `t1210-eternalblue`, `t1482-trustdisc`. One stdlib generator (`gen.py`, copied into each lab) writes SMB1/SMB2 sessions, SPNEGO/NTLMSSP messages, DCERPC bind/bind_ack/request/response PDUs and LDAP BER from the specs and tool sources; every stub, data block and NTLM response is filler (no exploit payload, shellcode or credential). tshark verified every claim (`expect.json`, `verify.json`). Timing, rate and segmentation are not claimed for these.
- Bundle paths (repo-relative, under `examples/2026-12-05-attack-us26-batch2/`):
  - `rules-suricata/<capture>.rules` — delivery files, 11 (no file for T1070.005: a rules file with no rule fails `suricata.sh lint` on its own).
  - `lab/suricata/G3/rules-tested/<sid>.<name>.rules` — the per-rule files that were tested (one alerting rule each, plus its helper).
  - `lab/suricata/G3/labs/<lab>/` — mission.md, mechanism.md, expect.json, generators, compose files, `out/` traces (all < 1 MB) with provenance, verify.json, trace documents and `out/profiles/`; `lab/suricata/G3/SHA256SUMS` covers every pcap.
  - `lab/suricata/G3/test_rules.sh` (every test command), `test-results.txt` (all check lines of the final runs), `matrix.txt` (all rules on all traces), `et-compare.txt` (ET Open on the same traces), `check_attack_signal.txt`, `questions.md`.

## Cross-rule matrix (all 24 rules on all 26 lab traces, default variables)

```
PASS lint      24 rule(s) loaded, 0 failed, exit 0
PASS lint      24 rule(s) loaded, 0 failed, exit 0
t1003-dcsync/out/attack.pcap: 1:1092360 1 
t1003-dcsync/out/benign.pcap: 
t1033-qwinsta/out/attack-legacy.pcap: 1:1092370 1 
t1033-qwinsta/out/attack-lsm.pcap: 1:1092371 1 
t1033-qwinsta/out/benign.pcap: 
t1176-extension/out/attack.pcap: 1:1092310 2 1:1092311 2 1:1092312 1 
t1176-extension/out/benign.pcap: 
t1187-forced-auth/out/attack-smb1.pcap: 1:1092381 1 
t1187-forced-auth/out/attack-smb2.pcap: 1:1092380 1 
t1187-forced-auth/out/benign-smb1.pcap: 
t1187-forced-auth/out/benign-smb2.pcap: 
t1204-wget/out/attack.pcap: 1:1092320 2 
t1204-wget/out/benign.pcap: 
t1210-eternalblue/out/attack-check.pcap: 1:1092341 1 1:1092342 1 
t1210-eternalblue/out/attack-exploit.pcap: 1:1092340 1 
t1210-eternalblue/out/benign.pcap: 
t1210-ftp/out/attack-modcopy.pcap: 1:1092332 1 
t1210-ftp/out/attack-proftpd.pcap: 1:1092331 1 
t1210-ftp/out/attack-vsftpd.pcap: 1:1092330 1 
t1210-ftp/out/benign.pcap: 
t1482-trustdisc/out/attack.pcap: 1:1092390 1 
t1482-trustdisc/out/benign.pcap: 
t1569-psexec/out/attack.pcap: 1:1092350 1 1:1092351 2 
t1569-psexec/out/benign.pcap: 
t1586-hydra/out/attack.pcap: 1:1092301 31 1:1092302 15 
t1586-hydra/out/benign.pcap:
```

Every attack trace raises only its own capture's sids; every benign trace raises nothing. The final rule files were re-tested end to end with `lab/suricata/G3/test_rules.sh` after the last edit (all 20 `RESULT PASS`).

## Existing rules (ET Open 7.0.17, replayed after the rules were written)

`emerging.rules.tar.gz` for suricata-7.0.17 downloaded 2026-12-05 (sha256 314652ab080d3116c87dabbc68bf31f716b28add6377b8fb09e79cbfe62e442c), 53,150 enabled rules, same variables:

```
t1003-dcsync/attack: none
t1003-dcsync/benign: none
t1033-qwinsta/attack-legacy: 2067085 ET INFO NTLM Session Setup Request - Negotiate x1; 2067086 ET INFO NTLMv1 Session Setup Response - Challenge x1; 2067087 ET INFO NTLM Session Setup Request - Auth x1
t1033-qwinsta/attack-lsm: 2067085 ET INFO NTLM Session Setup Request - Negotiate x1; 2067086 ET INFO NTLMv1 Session Setup Response - Challenge x1; 2067087 ET INFO NTLM Session Setup Request - Auth x1
t1033-qwinsta/benign: 2067085 ET INFO NTLM Session Setup Request - Negotiate x1; 2067086 ET INFO NTLMv1 Session Setup Response - Challenge x1; 2067087 ET INFO NTLM Session Setup Request - Auth x1
t1176-extension/attack: 2006380 ET INFO Outgoing Basic Auth Base64 HTTP Password detected unencrypted x1
t1176-extension/benign: 2006380 ET INFO Outgoing Basic Auth Base64 HTTP Password detected unencrypted x1
t1187-forced-auth/attack-smb1: 2067085 ET INFO NTLM Session Setup Request - Negotiate x1; 2067086 ET INFO NTLMv1 Session Setup Response - Challenge x1; 2067087 ET INFO NTLM Session Setup Request - Auth x1
t1187-forced-auth/attack-smb2: 2067085 ET INFO NTLM Session Setup Request - Negotiate x1; 2067086 ET INFO NTLMv1 Session Setup Response - Challenge x1; 2067087 ET INFO NTLM Session Setup Request - Auth x1
t1187-forced-auth/benign-smb1: 2067085 ET INFO NTLM Session Setup Request - Negotiate x1; 2067086 ET INFO NTLMv1 Session Setup Response - Challenge x1; 2067087 ET INFO NTLM Session Setup Request - Auth x1
t1187-forced-auth/benign-smb2: 2067085 ET INFO NTLM Session Setup Request - Negotiate x1; 2067086 ET INFO NTLMv1 Session Setup Response - Challenge x1; 2067087 ET INFO NTLM Session Setup Request - Auth x1
t1204-wget/attack: 2000418 ET INFO Executable and linking format (ELF) file download x1; 2018959 ET INFO PE EXE or DLL Windows file download HTTP x1; 2019158 ET MALWARE Possible Malicious Invoice EXE x1; 2027076 ET INFO Wget Request for Executable x1
t1204-wget/benign: 2018959 ET INFO PE EXE or DLL Windows file download HTTP x1; 2019158 ET MALWARE Possible Malicious Invoice EXE x1
t1210-eternalblue/attack-check: 2025649 ET EXPLOIT Possible ETERNALBLUE Probe MS17-010 (MSF style) x1; 2025992 ET EXPLOIT Possible ETERNALBLUE Probe MS17-010 (Generic Flags) x1; 2067085 ET INFO NTLM Session Setup Request - Negotiate x1; 2067086 ET INFO NTLMv1 Session Setup Response - Challenge x1; 2067087 ET INFO NTLM Session Setup Request - Auth x1; 2102465 GPL NETBIOS SMB-DS IPC$ share access x1
t1210-eternalblue/attack-exploit: 2067085 ET INFO NTLM Session Setup Request - Negotiate x1; 2067086 ET INFO NTLMv1 Session Setup Response - Challenge x1; 2067087 ET INFO NTLM Session Setup Request - Auth x1; 2102465 GPL NETBIOS SMB-DS IPC$ share access x1
t1210-eternalblue/benign: 2067085 ET INFO NTLM Session Setup Request - Negotiate x1; 2067086 ET INFO NTLMv1 Session Setup Response - Challenge x1; 2067087 ET INFO NTLM Session Setup Request - Auth x1; 2102465 GPL NETBIOS SMB-DS IPC$ share access x1
t1210-ftp/attack-modcopy: none
t1210-ftp/attack-proftpd: none
t1210-ftp/attack-vsftpd: none
t1210-ftp/benign: none
t1482-trustdisc/attack: 2034771 ET INFO Successful Non-Anonymous LDAPv3 Bind Request Outbound x1; 2034812 ET INFO Non-Anonymous LDAPv3 Bind Request Outbound x1
t1482-trustdisc/benign: 2034771 ET INFO Successful Non-Anonymous LDAPv3 Bind Request Outbound x1; 2034812 ET INFO Non-Anonymous LDAPv3 Bind Request Outbound x1
t1569-psexec/attack: 2010781 ET INFO PsExec service created x2; 2025701 ET INFO SMB2 NT Create AndX Request For an Executable File x1; 2067085 ET INFO NTLM Session Setup Request - Negotiate x1; 2067086 ET INFO NTLMv1 Session Setup Response - Challenge x1; 2067087 ET INFO NTLM Session Setup Request - Auth x1
t1569-psexec/benign: 2067085 ET INFO NTLM Session Setup Request - Negotiate x1; 2067086 ET INFO NTLMv1 Session Setup Response - Challenge x1; 2067087 ET INFO NTLM Session Setup Request - Auth x1
t1586-hydra/attack: 2006380 ET INFO Outgoing Basic Auth Base64 HTTP Password detected unencrypted x1; 2008453 ET SCAN Tomcat Auth Brute Force attempt (admin) x1; 2011497 ET SCAN Hydra User-Agent x1; 2025855 ET WEB_SPECIFIC_APPS Microhard Systems 3G/4G Cellular Ethernet and Ser x1
t1586-hydra/benign: 2006380 ET INFO Outgoing Basic Auth Base64 HTTP Password detected unencrypted x1
```

ET Open already covers: Hydra User-Agent (2011497), PsExec service creation (2010781), Wget request for an executable (2027076), the MS17-010 check (2025649, 2025992). It has nothing enabled for DCSync, MS-TSTS session enumeration, trustedDomain LDAP searches, the browser extension, the FTP backdoors (2013188 and the ACIDBITCHEZ rule exist but are disabled) or the EternalBlue exploit framing with zeroed data (its M2/M3 rules match real exploit bytes). Its INFO NTLM, LDAP-bind and Basic-auth rules fire on attack and benign alike.

## Exact test commands (DGX)

```bash
. ~/experiments/attack-us26-b2/bin/env.sh
W=~/experiments/attack-us26-b2/rulegen/suricata-G3; set -a; . $W/work/paths.env; set +a     # WORK, R, S, CL
$S/cyberlab_deps.sh probe --repo $R                                   # local checkout: .../cyberlab/skills/cyberlab/scripts
$S/cyberlab_deps.sh acquire --session suricata-G3 --session-file $WORK/cyberlab-session --repo $R
$S/suricata.sh image && $S/suricata.sh info
python3 $S/fetch_intel.py T1003.006        # every id listed in the fairness statement; --capec for each technique
cd $R/labs
python3 t1204-wget/mkfiles.py                                         # inert download files
$CL/cyberlab new t1586-hydra --from http-payloads                     # also t1176-extension, t1204-wget; t1210-ftp --from ftp-bruteforce
$CL/cyberlab check t1586-hydra && $CL/cyberlab run t1586-hydra attack && $CL/cyberlab run t1586-hydra benign
$CL/cyberlab run t1210-ftp attack-vsftpd                              # also attack-proftpd, attack-modcopy, benign
$CL/cyberlab craft t1003-dcsync attack.pcap --script gen.py -- attack.pcap@t1003   # one per crafted trace (lab and key in gen.py TRACES)
$S/test_rule.sh --rule $R/rules/1092360.drsuapi_getncchanges_dcsync.rules --sid 1092360 \
  --attack $R/labs/t1003-dcsync/out/attack.pcap --benign $R/labs/t1003-dcsync/out/benign.pcap \
  --benign $R/labs/t1033-qwinsta/out/benign.pcap --benign $R/labs/t1569-psexec/out/attack.pcap \
  --var 'HOME_NET=[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]' --var EXTERNAL_NET=any \
  --evidence $WORK/evidence/1092360-final --profiles rule-test --cyberlab $CL                  # one per rule: lab/suricata/G3/test_rules.sh
W=~/experiments/attack-us26-b2/rulegen/suricata-G3 bash $WORK/test_rules.sh                    # all tests + combined lint + matrix
python3 $S/check_attack_signal.py --report <this file> --rule $R/rules/<sid>.<name>.rules ...  # RESULT PASS, lab/suricata/G3/check_attack_signal.txt
```

## Residual risks and evasions

- **Crafted evidence.** Eleven rules (DCERPC, SMB, LDAP) were proven only on synthetic traces written from specs and tool sources, not on the real tools. Real Windows traffic may pack several SMB or DCERPC messages in one segment, use multi-context binds, alter_context or SMB3 encryption. The fixed-offset SMB1 rules (1092340-1092342) assume one SMB message at the start of a TCP payload.
- **Topology dependence (1092380/1092381).** Recall depends on the attacker's SMB server having a non-RFC 1918 address; a forced logon to an internal attacker host is missed. If the "SMB1"/"SMB2" capture names are capture numbers rather than SMB versions, only the union of both files is version-independent; that holds when the files are loaded together, as the pilot harness does, but a per-file scorer would see one version per file.
- **Benign look-alikes with real FP potential:** DC-to-DC replication (1092360), software deployment and admin PsExec use (1092350/1092351), remote session queries by RDS administrators (1092370/1092371), legitimate SMB to cloud file shares (1092380/1092381), Wget fetching ELF/PE tools on Linux servers (1092320), NAT-aggregated web logins (1092302).
- **Encryption:** SASL-sealed LDAP or LDAPS blinds 1092390 (dsquery seals only when ADSI is asked to); HTTPS blinds the HTTP rules; SMB3 encryption blinds all SMB rules. DCERPC privacy does not affect 1092360.
- **Tool specificity:** 1092310-1092312 follow one public extension's code; renamed indices or another extension evade them. 1092330-1092332 cover the three Metasploit unix/ftp RCE modules only; which module the dataset used is unknown.
- **Checksums:** evaluate with `-k none`; with `checksum-checks: auto` the lab traces themselves lose their alerts.
- **Benign library not attached:** the shared `benign-noise` lab (fixed subnet) was in use by another writer (`cyberlab-g1suri-benign-noise_*` networks), so its scenarios were not run; benign coverage is the per-lab benign traces plus every other lab's traces in the matrix.

## Unattended questions (recommended answer taken)

See `lab/suricata/G3/questions.md`: variant/port (cleartext protocol on the tool's default port; HTTP 9200 for the extension, 80/8080 for Wget, 21 FTP, 445 SMB, 389 LDAP, dynamic TCP for drsuapi), thresholds (skill-proposed, per rule header), variables (harness HOME_NET), PR no, one cyberlab mission per capture family instead of per rule (WORKAROUND: accept), repo sync and `register_test.sh`/`regression.sh` skipped (scratch repo, no git; WORKAROUND: accept), raw-byte fallbacks for the Suricata parser limits above (WORKAROUND: accept), crafted evidence where no runnable Windows endpoint exists (accept, labelled synthetic).

## How the attack works and how the rule detects it

### Rules 1092301 and 1092302 — THC-Hydra HTTP login brute force (T1586.001)

**Attack.** THC-Hydra tries one password per HTTP request against a web login: http-post-form posts the login form, http-get sends HTTP Basic credentials. The dataset files this under T1586.001 (compromise accounts); the network behaviour is T1110.001 password guessing.

**Signal.** HTTP requests from the attacker to the web server. Hydra writes a fixed default User-Agent naming itself: "Mozilla/5.0 (Hydra)" in hydra-http-form.c and "Mozilla/4.0 (Hydra)" in hydra-http.c (proxy variants "(Hydra Proxy)"). Independently of the header, a guessing run posts a password field many times a minute from one source; people log in a few times.

**Rule logic.** 1092301: alert http, to_server, http.user_agent starts with "Mozilla" and contains "(Hydra". 1092302: alert http, to_server, method POST, request body with a form field whose name contains "pass" (pcre on the body), detection_filter by_src 10 in 60 s.

**Look-alikes.** Browser logins, typos, password-change forms and Basic-auth admin requests: the lab benign trace has three password posts in a minute and no Hydra header; both rules stayed silent. NAT gateways that aggregate many users behind one address can reach 10 password posts a minute (1092302 only).

**Evasions.** Hydra's H=User-Agent option replaces the header (1092301 misses it); slow guessing under 10 posts a minute or rotating source addresses evade 1092302; HTTPS hides both; JSON logins (password in a JSON body) are not covered by the form pcre.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1110/001/ — password guessing (fetched with fetch_intel.py)
- Attack: https://github.com/vanhauser-thc/thc-hydra/blob/master/hydra-http-form.c — default User-Agent "Mozilla/5.0 (Hydra)", form posting
- Attack: https://github.com/vanhauser-thc/thc-hydra/blob/master/hydra-http.c — default User-Agent "Mozilla/4.0 (Hydra)"
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz — ET SCAN Hydra User-Agent (sid 2011497) keys on the same header

**References.**
- ATT&CK: T1586.001 https://attack.mitre.org/techniques/T1586/001/ — Compromise Accounts: Social Media Accounts (dataset label); T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing
- CAPEC: CAPEC-49 https://capec.mitre.org/data/definitions/49.html — Password Brute Forcing
- CVE: none found — searched: cve.org via the ATT&CK page and tool sources fetched in this run (password guessing, tool behaviour, no vulnerability)

### Rules 1092310, 1092311 and 1092312 — Malicious-Browser-Extension exfiltration (T1176)

**Attack.** The tool named by the dataset, nigamaviral/Malicious-Browser-Extension, is a Chrome extension (loaded unpacked) that replaces the new-tab page. Its background script posts the browsing history, search-engine queries included, every cookie header and every typed password to the attacker's Elasticsearch over HTTP (port 9200 in its configuration), and polls that server for redirect rules and JavaScript/DOM to inject.

**Signal.** HTTP from the infected browser to the collection server. getHistory posts {"url":["LASTVISIT_MS:   URL", ...],"userid":...} to /history/data/ (a 10-13 digit timestamp, a colon and three spaces); the cookie and credential listeners post {"data":{"userid":..., "cookie"|"password"|"phishing"|"scriptphish":...}} to /cookies/data/USERID+HASH and /credentials/data/; timerEvent and injectionEvent GET /router/data/_search, /js/data/_search?q=data.userid:... and /dom/data/_search?q=data.userid:.... Those index paths with those document shapes are the tool's, not Elasticsearch defaults.

**Rule logic.** 1092310: alert http, to_server, POST, http.uri starts /history/data/, body starts {"url":[" and pcre for the ms-timestamp-colon-three-spaces encoding. 1092311: POST, uri ^/(cookies|credentials)/data/, body starts {"data":{"userid":" with a cookie/password/phishing/scriptphish key. 1092312: GET, uri ^/router/data/_search or ^/(js|dom)/data/_search?q=data.userid:, threshold limit 1 per 300 s by_src.

**Look-alikes.** Legitimate Elasticsearch use on the same port (health, _doc indexing into an index named "history", _bulk, Kibana _search on /user and /history/data/_search): the lab benign trace stayed silent for all three. A real Elasticsearch application using indices named history/cookies/credentials with type "data" and the same JSON shape would fire.

**Evasions.** Any rebuild of the extension with other index names, field names or an HTTPS baseURL evades all three; the hardcoded server address is deliberately not used. Other malicious extensions (different code) are not covered: the rules are tool-specific.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1176/ — Software Extensions (fetched with fetch_intel.py)
- Attack: https://github.com/nigamaviral/Malicious-Browser-Extension/blob/master/extension/background.js — request paths, JSON bodies and polling
- Detection: none found — searched: ET Open 7.0.3 and 7.0.17 rules (Malicious-Browser-Extension, /history/data/), GitHub search for the repository name

**References.**
- ATT&CK: T1176 https://attack.mitre.org/techniques/T1176/ — Software Extensions (Browser Extensions)
- CAPEC: CAPEC-698 https://capec.mitre.org/data/definitions/698.html — Install Malicious Extension
- CVE: none found — searched: cve.org via the ATT&CK page and the tool repository (no vulnerability: a user-installed extension)

### Rule 1092320 — executable downloaded with Wget from a malicious link (T1204.001)

**Attack.** The user is lured into running a link with GNU Wget (the tool the dataset names), which fetches a Windows or Linux executable from the attacker's server; running it is the user-execution step.

**Signal.** HTTP over any TCP port: the request carries Wget's default User-Agent "Wget/VERSION" (GNU Wget manual), and the response body starts with an executable magic, "MZ" (PE) or 0x7f "ELF". Wget normally fetches documents and archives, and a browser downloading an executable does not send a Wget User-Agent.

**Rule logic.** Helper 1092321 (noalert): alert http, to_server, http.user_agent starts "Wget/", flowbits set g3.wget.request. 1092320: alert http, to_client, flowbits isset, file.data pcre ^(MZ|\x7fELF).

**Look-alikes.** Wget downloading text, HTML and PDF, and a browser User-Agent downloading the same .exe: silent in the lab (real wget 1.21.3). Package managers and scripts that use Wget to fetch ELF/PE tools (installers, CI agents) are a real false-positive source.

**Evasions.** wget -U with a browser User-Agent; curl or a browser instead of Wget; HTTPS; archives (zip, tar) or scripts instead of a bare executable; payloads split or encoded.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1204/001/ — Malicious Link (fetched with fetch_intel.py)
- Attack: https://www.gnu.org/software/wget/manual/wget.html — Wget identifies as "Wget/version"
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz — ET rules pair a Wget/ User-Agent with suspicious downloads (e.g. 2002823, Kinsing/Mirai Wget rules)

**References.**
- ATT&CK: T1204.001 https://attack.mitre.org/techniques/T1204/001/ — User Execution: Malicious Link
- CAPEC: none found — searched: fetch_intel.py T1204.001 --capec (MITRE CAPEC STIX bundle)
- CVE: none found — searched: cve.org via the ATT&CK page (user execution, no vulnerability)

### Rules 1092330, 1092331 and 1092332 — Metasploit FTP remote code execution (T1210)

**Attack.** The dataset says "Remote code execution exploiting an FTP server vulnerability" with Metasploit, without naming the module. The three unix/ftp RCE exploits in Metasploit each trigger their flaw with one control-channel command: vsftpd_234_backdoor sends a USER name ending in ":)" (the backdoor planted in the vsftpd 2.3.4 tarball, CVE-2011-2523, opens a shell on 6200), proftpd_133c_backdoor sends "HELP ACIDBITCHEZ" (ProFTPD 1.3.3c tarball backdoor), proftpd_modcopy_exec sends unauthenticated SITE CPFR /proc/self/cmdline and SITE CPTO into a file named after PHP code (mod_copy, CVE-2015-3306).

**Signal.** FTP control channel, client to server: a USER line ending in ":)"; the line "HELP ACIDBITCHEZ"; a SITE CPFR/CPTO line whose path contains /proc/self/ or <?php. Normal clients never send these.

**Rule logic.** Raw TCP (not app-layer ftp): 1092330 alert tcp to port 21, content "USER " and ":)" with pcre ^USER\s[^\r\n]*:\)\r?$ (m); 1092331 alert tcp, content "HELP ACIDBITCHEZ" nocase; 1092332 alert tcp, content SITE/CP, pcre ^SITE\s+CP(FR|TO)\s+...(/proc/self/|<?php). First iteration used alert ftp and missed 1092331/1092332: Suricata 7.0.17 labels a session ftp only when the client starts with a known command, and these sessions open with HELP or SITE (app_proto failed).

**Look-alikes.** A normal login, LIST, RETR, SITE CHMOD, HELP and HELP SITE against the same real ProFTPD: silent. User names that end in ":)" in other TCP/21 protocols do not exist in practice.

**Evasions.** Other Metasploit FTP modules (buffer overflows against Windows FTP servers) are not covered; for vsftpd any user name ending ":)" is detected, but a split USER line across segments is handled only by stream reassembly; mod_copy with other source paths (not /proc/self, no PHP in the name) evades 1092332.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1210/ — Exploitation of Remote Services (fetched with fetch_intel.py)
- Attack: https://www.cve.org/CVERecord?id=CVE-2011-2523 — vsftpd 2.3.4 backdoor
- Attack: https://www.cve.org/CVERecord?id=CVE-2015-3306 — ProFTPD mod_copy SITE CPFR/CPTO
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/unix/ftp/vsftpd_234_backdoor.rb — USER "RANDOM:)"
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/unix/ftp/proftpd_133c_backdoor.rb — HELP ACIDBITCHEZ
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/unix/ftp/proftpd_modcopy_exec.rb — SITE CPFR /proc/self/cmdline, SITE CPTO PHP code
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz — ET Open ships two disabled rules for the same triggers: 2013188 "ET EXPLOIT VSFTPD Backdoor User Login Smiley" (alert ftp, USER then ":)") and "ET FTP ProFTPD Backdoor Inbound Backdoor Open Request (ACIDBITCHEZ)" (tcp/21); none for mod_copy

**References.**
- ATT&CK: T1210 https://attack.mitre.org/techniques/T1210/ — Exploitation of Remote Services
- CAPEC: none found — searched: fetch_intel.py T1210 --capec (MITRE CAPEC STIX bundle)
- CVE: CVE-2011-2523 https://www.cve.org/CVERecord?id=CVE-2011-2523 — vsftpd 2.3.4 backdoor; CVE-2015-3306 https://www.cve.org/CVERecord?id=CVE-2015-3306 — ProFTPD 1.3.5 mod_copy

### Rules 1092340, 1092341 and 1092342 — Metasploit EternalBlue MS17-010 (T1210)

**Attack.** ms17_010_eternalblue overflows the SMB1 server (CVE-2017-0144) while it converts an OS/2 FEA list larger than 0x10000 bytes: it sends the list in an NT_TRANSACT request with function 0 and setup 0 (send_big_trans2) and completes it with TRANS2_SECONDARY messages. Before that, Metasploit checks the target with a TRANSACTION PeekNamedPipe on FID 0 (an unpatched host answers STATUS_INSUFF_SERVER_RESOURCES) and knocks for DoublePulsar with TRANS2 SESSION_SETUP (MID 65).

**Signal.** SMB1 requests to TCP 445: NT_TRANSACT (0xA0) with Function 0 and TotalDataCount above 0xFFFF; TRANSACTION (0x25) with setup 0x0023 PeekNamedPipe on FID 0 and the name \PIPE\; TRANSACTION2 (0x32) with setup 0x000E SESSION_SETUP. NT_TRANSACT function codes start at 1 and normal NT transactions carry small data; clients peek pipes they opened, never FID 0; TRANS2_SESSION_SETUP is reserved.

**Rule logic.** alert smb, to_server. 1092340: content |ff|SMB|a0| at offset 4, byte_test function (2 bytes at 73) = 0 and TotalDataCount (4 bytes at 44) > 65535. 1092341: |ff|SMB|25| at 4, |23 00 00 00| at offset 65, then \PIPE\ . 1092342: |ff|SMB|32| at 4, |0e 00| at offset 65.

**Look-alikes.** RAP NetShareEnum over \PIPE\LANMAN (TRANSACTION), TRANS2 FIND_FIRST2, NT_TRANSACT NOTIFY_CHANGE and plain SMB1 logons: silent.

**Evasions.** Offsets assume each SMB1 message starts its own NetBIOS record at the start of a TCP payload; several messages packed in one segment move the offsets. Other MS17-010 tools (the original ETERNALBLUE, AutoBlue) use different framing: 1092340 still applies when they use NT_TRANSACT function 0; SMB2-only or patched networks see none of it.

**Sources.**
- Attack: https://www.cve.org/CVERecord?id=CVE-2017-0144 — SMBv1 remote code execution (fetched with fetch_intel.py)
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/windows/smb/ms17_010_eternalblue.rb — send_big_trans2, send_trans2_second
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/scanner/smb/smb_ms17_010.rb — PeekNamedPipe FID 0 probe, DoublePulsar TRANS2 SESSION_SETUP knock
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz — ET EXPLOIT ETERNALBLUE probe, M2/M3 and heap-spray rules (2024217-2024297 family)

**References.**
- ATT&CK: T1210 https://attack.mitre.org/techniques/T1210/ — Exploitation of Remote Services
- CAPEC: none found — searched: fetch_intel.py T1210 --capec (MITRE CAPEC STIX bundle)
- CVE: CVE-2017-0144 https://www.cve.org/CVERecord?id=CVE-2017-0144 — SMBv1 remote code execution (EternalBlue)

### Rules 1092350 and 1092351 — PsExec remote service execution (T1569.002)

**Attack.** PsExec copies PSEXESVC.exe to the ADMIN$ share, creates and starts the PSEXESVC service through the Service Control Manager RPC interface (MS-SCMR on \PIPE\svcctl: ROpenSCManagerW, RCreateServiceW, RStartServiceW), then exchanges input and output with the service over named pipes PSEXESVC and PSEXESVC-HOST-PID-stdin/stdout/stderr.

**Signal.** SMB to TCP 445, client to server: a DCERPC request on interface 367abb81-9844-35f1-ad32-98f038001003 with opnum 12 (RCreateServiceW; also 24, 44, 45 for the A/WOW64 variants), and the UTF-16LE name PSEXESVC in SMB requests (file create of the binary, pipe opens, the CreateService service name). Remote service queries are common; remote service creation is not.

**Rule logic.** 1092350: alert smb, to_server, dcerpc.iface 367abb81-9844-35f1-ad32-98f038001003, dcerpc.opnum 12,24,44,45 (Suricata parses DCERPC on the svcctl pipe). 1092351: alert smb, to_server, content P|00|S|00|E|00|X|00|E|00|S|00|V|00|C|00| nocase.

**Look-alikes.** "sc \\host query": svcctl OpenSCManagerW, OpenServiceW, QueryServiceStatus, plus share file reads: silent for both. Software deployment tools (SCCM, PDQ, admins using PsExec) create remote services legitimately and fire 1092350 (and 1092351 for PsExec itself).

**Evasions.** PsExec -r renames the service and pipes (1092351 misses, 1092350 still fires); impacket psexec uses random names (1092350 only); service creation through WMI, scheduled tasks or the registry avoids svcctl; SMB3 encryption hides everything.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1569/002/ — Service Execution (fetched with fetch_intel.py)
- Attack: https://hackthebox.com/blog/how-to-detect-psexec-and-lateral-movements — PSEXESVC service, %SystemRoot%\PSEXESVC.exe, PSEXESVC pipes
- Detection: https://ti.stamus-networks.io/open/stamus-lateral-rules.tar.gz — Stamus MS-SCMR RCreateServiceW (dcerpc.iface 367abb81..., opnum 12)

**References.**
- ATT&CK: T1569.002 https://attack.mitre.org/techniques/T1569/002/ — System Services: Service Execution; T1021.002 https://attack.mitre.org/techniques/T1021/002/ — Remote Services: SMB/Windows Admin Shares
- CAPEC: none found — searched: fetch_intel.py T1569.002 --capec (MITRE CAPEC STIX bundle)
- CVE: none found — searched: cve.org via the ATT&CK page (administrative feature, no vulnerability)

### Rule 1092360 — DCSync of the krbtgt account (T1003.006)

**Attack.** mimikatz lsadump::dcsync /user:krbtgt asks a domain controller, through the directory replication interface MS-DRSR (drsuapi), to replicate the krbtgt account as another DC would. It finds the dynamic port through the endpoint mapper on TCP 135, binds drsuapi with packet privacy, calls IDL_DRSBind and then IDL_DRSGetNCChanges, which returns the password hashes.

**Signal.** DCERPC over TCP from the attacker to the DC: a bind PDU naming interface e3514235-4b06-11d1-ab04-00c04fc2dcd2 and later request PDUs with opnum 3 (IDL_DRSGetNCChanges). Packet privacy encrypts the stub, but the bind and each request header stay in clear. Only domain controllers replicate, so GetNCChanges from any other host is DCSync.

**Rule logic.** Helper 1092361 (noalert): alert tcp, to_server, |05 00 0b| (bind) followed within 120 bytes by the drsuapi UUID in little-endian, sets flowbit g3.drsuapi.bind. 1092360: alert tcp, to_server, flowbit set, |05 00 00| then the data representation |10 00 00 00| then opnum |03 00| at its PDU offset. Raw bytes instead of dcerpc.iface: with an authenticated bind and AUTH3 Suricata 7.0.17 logged the bind but did not attach the interface to later requests in the lab (an unauthenticated control trace did match dcerpc.iface).

**Look-alikes.** A client binding drsuapi for DRSBind and DRSCrackNames (name translation): silent. Real DC-to-DC replication sends the same requests and fires unless the source addresses of the domain controllers are excluded.

**Evasions.** Kerberos or NTLM changes nothing (headers stay clear); request PDUs packed after other data in a segment still match through the stream; a DCSync over SMB named pipe (rare) is covered only if the flow carries the same bytes; a renamed tool does not matter. An attacker who replicates from a compromised DC is indistinguishable.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1003/006/ — DCSync (fetched with fetch_intel.py)
- Attack: https://blogs.redwan.work/2026/09/active-directory-dcsync-deconstructing.html — drsuapi UUID, dynamic TCP endpoint via EPM, packet privacy, IDL_DRSBind then GetNCChanges
- Detection: https://ti.stamus-networks.io/open/stamus-lateral-rules.tar.gz — Stamus MS-DRSUAPI IDL_DRSGetNCChanges (opnum 3)

**References.**
- ATT&CK: T1003.006 https://attack.mitre.org/techniques/T1003/006/ — OS Credential Dumping: DCSync
- CAPEC: none found — searched: fetch_intel.py T1003.006 --capec (the only candidate, mapped through the parent T1003, is a generic data-collection pattern that does not describe DCSync)
- CVE: none found — searched: cve.org via the ATT&CK page (abuse of a replication right, no vulnerability)

### Rules 1092370 and 1092371 — qwinsta / quser remote session discovery (T1033)

**Attack.** qwinsta and quser with /server list the sessions and logged-on users of a remote host through the Terminal Services runtime RPC interfaces ([MS-TSTS]): the legacy WinStation interface on \PIPE\Ctx_WinStation_API_service (RpcWinStationOpenServer, RpcWinStationEnumerate) or the LSM TermSrvEnumeration interface on \PIPE\LSM_API_service (RpcOpenEnum, RpcGetEnumResult).

**Signal.** SMB to TCP 445: a DCERPC bind naming LegacyApi 5ca4a760-ebb1-11cf-8611-00a0245420ed or TermSrvEnumeration 88143fd0-c28d-4b2b-8fef-8d882f6a9390, then a request with opnum 3 (RpcWinStationEnumerate) or opnum 0 (RpcOpenEnum). Remote session enumeration is an administrator or attacker action, not background traffic.

**Rule logic.** Helpers 1092372/1092373 (noalert): alert smb, to_server, |05 00 0b| followed by the interface UUID (little-endian), set flowbits g3.tsts.legacy / g3.tsts.enum. 1092370/1092371: flowbit set, request header |05 00 00| ... |10 00 00 00| ... opnum |03 00| or |00 00|. Raw bytes because Suricata 7.0.17 parses DCERPC inside SMB only for a fixed list of pipe names (svcctl, srvsvc, atsvc, lsarpc, samr, spoolss, winreg; rust/src/smb/smb.rs get_service_for_guid), which excludes both pipes.

**Look-alikes.** "net view" and workstation queries (srvsvc NetrShareEnum, wkssvc NetrWkstaGetInfo) and the PsExec SMB traces: silent. Because the opnum is not tied to the pipe, a later opnum 3 (or 0) request on another pipe in the same SMB connection after a TSTS bind also fires; Remote Desktop management consoles that enumerate sessions remotely fire legitimately.

**Evasions.** quser/qwinsta against the local host or over RDP produce no network RPC; SMB3 encryption hides the bind; query through WMI (Win32_LogonSession) or NetrSessionEnum/NetrWkstaUserEnum (srvsvc/wkssvc) instead of TSTS is not covered.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1033/ — System Owner/User Discovery (fetched with fetch_intel.py)
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/4f5ff568-2887-4c50-8b36-38bb85170b58 — MS-TSTS interface UUIDs and named pipes
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/fa654a9c-a67f-4e58-9fa7-5dd0ae6305a1 — RpcWinStationEnumerate (opnum 3)
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/635a479c-7213-426f-b6be-ffbe381c6302 — TermSrvEnumeration, RpcOpenEnum (opnum 0)
- Detection: none found — searched: ET Open 7.0.3 rules (qwinsta matches only a cleartext command-output rule, 2023213), Stamus lateral ruleset (no MS-TSTS rules)

**References.**
- ATT&CK: T1033 https://attack.mitre.org/techniques/T1033/ — System Owner/User Discovery
- CAPEC: CAPEC-577 https://capec.mitre.org/data/definitions/577.html — Owner Footprinting
- CVE: none found — searched: cve.org via the ATT&CK page (discovery, no vulnerability)

### Rules 1092380 and 1092381 — forced SMB authentication to an outside server (T1187)

**Attack.** The attacker makes a victim open a UNC path (\\attacker\share) on an SMB server it controls; Windows logs on automatically with NTLM and sends its NTLMv2 response, which the attacker extracts from the capture (NTLMssp-Extract reads NTLMSSP type 2 and type 3 messages from a pcap) and cracks offline.

**Signal.** SMB to TCP 445 from an internal client to an address outside the internal network carrying an NTLMSSP_AUTH message ("NTLMSSP" 0x00 then type 3). Internal clients authenticate to internal file servers; an SMB logon leaving the organisation is the trace of forced authentication. NTLMssp-Extract itself works offline and has no wire signal.

**Rule logic.** alert smb [10.0.0.0/8,172.16.0.0/12,192.168.0.0/16] any -> ![10.0.0.0/8,172.16.0.0/12,192.168.0.0/16] any, to_server: 1092380 content |fe|SMB then NTLMSSP|00 03 00 00 00| (SMB2), 1092381 content |ff|SMB|73| then the same (SMB1 SESSION_SETUP_ANDX). Together they are one version-independent rule, split by SMB version so the two capture files carry no duplicate logic; the #91 harness concatenates all our Suricata files into one ruleset per engine (pilot `run_one.sh`), so both apply to both captures. Addresses are written as the RFC 1918 list rather than $HOME_NET (the harness replays our rules with HOME_NET=any).

**Look-alikes.** The same SMB1 and SMB2 NTLM logons to an internal file server (10.0.0.20) and the PsExec and qwinsta SMB traces: silent. Legitimate SMB to cloud file shares (Azure Files over 445) or partner networks outside HOME_NET fires.

**Evasions.** An attacker SMB server inside HOME_NET (the rule depends on topology); WebDAV or HTTP NTLM forced authentication (not SMB); Kerberos instead of NTLM; blocked outbound 445 (then nothing to capture either).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1187/ — Forced Authentication (fetched with fetch_intel.py)
- Attack: https://github.com/sinnaj-r/NTLMssp-Extract — offline extraction of NetNTLMv2 from captured NTLMSSP challenge and authenticate messages
- Detection: https://rules.evebox.org/pub/et/open/2044665 — ET INFO Outbound SMB NTLM Auth Attempt to External Address

**References.**
- ATT&CK: T1187 https://attack.mitre.org/techniques/T1187/ — Forced Authentication
- CAPEC: none found — searched: fetch_intel.py T1187 --capec (MITRE CAPEC STIX bundle)
- CVE: none found — searched: cve.org via the ATT&CK page (protocol behaviour, no vulnerability)

### Rule 1092390 — dsquery domain trust discovery over LDAP (T1482)

**Attack.** dsquery * -filter "(objectClass=trustedDomain)" (the ATT&CK example for T1482) asks a domain controller over LDAP for the trustedDomain objects under CN=System, which describe every trust of the domain.

**Signal.** LDAP over TCP 389 or 3268, client to server: a searchRequest whose BER filter is an equality match of objectClass or objectCategory with the value "trustedDomain" (04 0b objectClass 04 0d trustedDomain). Normal directory clients search users, groups and computers, not trust objects.

**Rule logic.** alert tcp any any -> any [389,3268], to_server, content "trustedDomain" nocase, pcre \x04(\x0bobjectClass|\x0eobjectCategory)\x04\x0dtrustedDomain. Raw TCP: Suricata 7.0.17 has no LDAP parser (lab: app_proto failed).

**Look-alikes.** User, domain and group searches: silent. Directory tools and services that read trusts over LDAP (AD sync tools, some identity products) would fire.

**Evasions.** SASL-sealed LDAP (ADSI with ADS_USE_SEALING, Kerberos) or LDAPS hides the filter; per the Microsoft ADSI documentation ADSI encrypts only when the caller asks for sealing or SSL, so a plain dsquery search can be cleartext, but domain policies that require signing and sealing would make the rule blind. nltest /domain_trusts and Get-ADTrust over Netlogon RPC or ADWS (9389) are not covered; a filter written as a substring or presence match evades the pcre.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1482/ — Domain Trust Discovery, dsquery example (fetched with fetch_intel.py)
- Attack: https://learn.microsoft.com/en-us/windows/win32/adschema/c-trusteddomain — trustedDomain class
- Attack: https://learn.microsoft.com/en-us/windows/win32/adsi/binding-with-encryption — ADSI encrypts only with ADS_USE_SEALING or SSL
- Detection: none found — searched: ET Open 7.0.3 rules (trustedDomain), Stamus lateral ruleset (only Netlogon/LSA trust enumeration RPC)

**References.**
- ATT&CK: T1482 https://attack.mitre.org/techniques/T1482/ — Domain Trust Discovery
- CAPEC: none found — searched: fetch_intel.py T1482 --capec (MITRE CAPEC STIX bundle)
- CVE: none found — searched: cve.org via the ATT&CK page (discovery, no vulnerability)
