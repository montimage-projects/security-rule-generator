# Issue #91 batch 2 — Snort 3 rules, writer snort-G3

Engine: Snort 3.7.3.0, image snort-rule-generator/snort:3.7.3.0 (id 7a0cabd7a93c, arm64), run only on the DGX (ssh alias dgx-spark-remote) through
$SRG/skills/snort-rule-generator/scripts/snort.sh (`INFO image snort-rule-generator/snort:3.7.3.0 7a0cabd7a93c 3.7.3.0`).
Skill: snort-rule-generator v1.9.0 (security-rule-generator main f0f4c4d, DGX copy ~/workspace/montimage-projects/srg-attack-us26-b2, read-only).
Run mode: **unattended** (no push, no PR, no issue, no commit; the local checkout's git state was not touched).
Traces: cyberlab skill, local checkout ~/experiments/attack-us26-b2/cyberlab at 123cef8 (session snort-G3); tools image cyberlab/tools:local (TShark 4.2.5).
Work dir: dgx-spark-remote:~/experiments/attack-us26-b2/rulegen/snort-G3/ (scratch rules repo repo/, labs repo/labs/, evidence evidence/, sources src/, intel intel/, final rule files final/).

Result: **17 alerting rules (plus 6 flowbits:noalert helpers) for 11 of the 12 captures; 1 capture (T1070.005) has no rule.** Every rule passes
test_rule.sh (prelint, shape, lint, cyberlab provenance and verify, runtime, attack >= 1, benign 0) and the capture-profile pass
(`--profiles rule-test`). Evidence is lab captures for T1187, T1204.001, T1482 and T1586.001 and crafted (synthetic) cyberlab traces for the
rest; crafted traces carry only protocol headers and inert placeholder bodies. As a claim about the dataset each rule is at most PARTIAL:
none was tested on dataset traffic and the crafted ones show only how the tool sources were read.

## Fairness statement

- **Given:** the 12 capture names and their one-line metadata from the task (technique, tactic, attack sentence, protocol, tool), the sid
  range 1091301-1091399, the setup notes (/private/tmp/.../setup/notes.md: engine images and recipe) and the skill.
- **Looked at (all fetched in this run, 2026-12-05, on the DGX):** ATT&CK pages through fetch_intel.py: T1003, T1003.006, T1033, T1070,
  T1070.005, T1176, T1176.001, T1187, T1204, T1204.001, T1210, T1482, T1569, T1569.002, T1586, T1586.001, T1110, T1110.001, T1557.001;
  CVE records CVE-2011-2523, CVE-2015-3306, CVE-2010-4221, CVE-2017-0143, CVE-2017-0144; CAPEC-49. Tool sources: thc-hydra
  hydra-http-form.c, hydra-http.c; Responder Responder.conf (master and v2.3.3.9), servers/SMB.py, settings.py; impacket smbserver.py,
  examples/smbserver.py, dcerpc/v5 drsuapi.py, tsts.py, scmr.py, examples/psexec.py; Metasploit vsftpd_234_backdoor.rb,
  proftpd_modcopy_exec.rb, proftpd_133c_backdoor.rb, ms17_010_eternalblue.rb, ms17_010_psexec.rb; mimikatz kuhl_m_lsadump_dc.c,
  kull_m_rpc_ms-drsr_c.c; GNU wget src/http.c (GitHub mirror); GitHub repository search "Malicious-browser-extension" and the sources of
  nigamaviral/Malicious-Browser-Extension and RaviNayyar/MaliciousBrowserExtension. Public rules: ET Open emerging-all.rules
  (snort-2.9.0, grep only) and the Snort 3 community rules. Two learn.microsoft.com spec pages (MS-DRSR, MS-TSTS) returned "not found"
  and were not used; nor was the MS-SCMR page (third learn.microsoft.com fetch, also not usable). For output format only: the pilot bundle
  examples/2026-12-02-attack-us26 (rulegen/snort.md, rules/1091012.sqlmap_user_agent.rules, lab/snort/labs/1091052.loic_tcp_flood and
  1091010.dvwa_sqli files).
- **Not touched:** nothing under ~/datasets/, ~/experiments/attack-us26-b2/repro, ~/experiments/attack-us26*/ other than this work dir and
  rulegen/snort-G3. During orientation, `ls rulegen/` showed the sibling writer directories and one listing of rulegen/snort-G1 and
  rulegen/snort-G1/src showed file names only (intel/, src/, hping3_*.c, goldeneye.py); no file of another writer was read. No
  CSE-CIC-IDS2018 data, flow labels or per-technique tables. Rules were tested only on traces generated in this run.

## Setup and deviations from the skill

- Rules repo: scratch repo repo/ with a .snort-rule-generator marker; repo sync skipped (no origin). Sids chosen by hand in 1091301-1091399,
  rev 1 (snort.sh next-sid would propose 1000001).
- Labs written by hand to cyberlab's contract (mission.md, mechanism.md, expect.json, docker-compose.yml); every lab passed `cyberlab check`
  and every trace `cyberlab run`/`cyberlab craft` + verify (RESULT PASS). benign-noise and ftp-benign.proftpd come from the cyberlab
  templates (`cyberlab new --from benign-noise | ftp-bruteforce`). Labs and replays ran one after the other (3 containers per lab run); two short
  debug `docker run`s (impacket smbserver.py import check, hydra -h) overlapped one lab run, so my container count briefly reached 4. Lab containers and networks were torn down by cyberlab; built lab images were removed at the end (`cyberlab down --images`).
- Crafted traces: the skill says "never a hand-made pcap"; the task's evidence policy asks for crafted inert traces for exploit and
  credential tools. They were made with `cyberlab craft <lab> <trace> --script gen_*.py` (stdlib generator plus a shared wire.py frame builder),
  so each carries cyberlab provenance (origin "crafted (synthetic)") and verify. Timing, rate and segmentation are UNTESTED on them; none of
  the crafted-evidence rules depends on a rate.
- Step 7 (register_test.sh, regression.sh) not run: the scratch repo has no tests/ suite and the deliverable is the bundle below.
- Per-technique $WORK files (brief.md, research.md, attack-signal.md, report.md) are consolidated in this file; the Step 3 `--explanation`
  gate is replaced by the stricter `--report` check on this file with all 17 per-sid rule files (RESULT PASS, below).
- check_attack_signal.py takes the rule id from the file name, so it ran on the per-sid files (repo/rules/<sid>.<name>.rules); the
  technique files hold exactly the same headers and rule lines.
- Unattended questions (questions.md): every feasibility WORKAROUND below was accepted (recommended answer).

## Engine findings (Snort 3.7.3.0, stock snort.lua)

1. **dce_iface / dce_opnum miss requests at RPC packet privacy.** On the same crafted DRSUAPI and SMB-pipe traces, a dce_iface+dce_opnum rule
   alerted at auth level 2 and 5 and gave 0 alerts at level 6 (RPC_C_AUTHN_LEVEL_PKT_PRIVACY), which DCSync, and often svcctl/TSTS, use.
   The DCE rules (1091301, 1091305, 1091306, 1091311) therefore read the cleartext PDU headers themselves: a flowbits helper on the bind
   PDU with the interface UUID in wire order, and a checker on the request PDU header with byte_test on the opnum (WORKAROUND, accepted).
2. dce_opnum accepts a single number or a range in quotes (`dce_opnum:"3-5"`); a comma list (`"12,24"`) is rejected at load.
3. A rule with dce_iface needs a `service:` (`netbios-ssn` or `dcerpc`) or Snort warns "has no service with dce_iface".
4. Checksums: the capture-profile pass reports `NOTE profile ... default(-k all)` for every lab capture (veth offload) and for the
   checksum-bad copies of every crafted trace: in Snort's default checksum mode the rules do not alert. **The evaluation needs -k none**
   (`config checksum_mode: none`). With -k none every profiled copy (checksum-bad, pcapng) gives the same verdict as the original.

## Result per technique

| Capture | Rule ids | Evidence provenance | Attack alerts | Benign alerts | Gate |
|---|---|---|---|---|---|
| T1003.006-OS_Credential_Dumping-DCERPC | 1091301 (+helper 1091302) | crafted | 2 / 2 (plain / packet privacy) | 0 | PASS |
| T1033-System_Owner-DCERPC | 1091305 (+1091307), 1091306 (+1091308) | crafted (benign also lab capture) | 1091305: 3 / 3 (sealed); 1091306: 2 | 0 | PASS |
| T1070.005-Indicator_Removal-SMB | no rule: removing a share connection is an ordinary SMB2 TREE_DISCONNECT/LOGOFF, identical to every normal share close; "net use" is not on the wire | — | — | — | n/a |
| T1176-Browser_Extensions-HTTP | 1091345 | crafted | 1 | 0 | PASS |
| T1187-Forced_Authentication-SMB1 | 1091335 | lab capture (smbclient NT1 to impacket smbserver.py) | 1 | 0 | PASS |
| T1187-Forced_Authentication-SMB2 | 1091335 (defined in the SMB1 file; the SMB2 file points to it, as other writers do for sibling captures) | lab capture (smbclient SMB2/SMB3 to impacket smbserver.py) | 2 | 0 | PASS |
| T1204.001-User_Execution-TCP | 1091325 (+1091327), 1091326 (+1091328) | lab capture (GNU wget 1.25.0, nginx) | 1091325: 2; 1091326: 1 | 0 | PASS |
| T1210-Exploitation_of_Remote_Services-FTP | 1091320, 1091321, 1091322 | crafted (benign also lab capture, ProFTPD) | 1 / 4 / 1 | 0 | PASS |
| T1210-Exploitation_of_Remote_Services-SMB | 1091315, 1091316 | crafted (inert headers; benign also lab capture, Samba) | 2 / 17 | 0 | PASS |
| T1482-Domain_Trust_Discovery-LDAP | 1091340 | lab capture (ldapsearch stand-in, OpenLDAP, cleartext) | 3 | 0 | PASS |
| T1569.002-System_Services-SVCCTL | 1091310, 1091311 (+1091312) | crafted (benign also lab capture, Samba) | 1091310: 6 / 6 (sealed) / 0 (renamed); 1091311: 1 / 1 / 1 | 0 | PASS |
| T1586.001-Compromise_Accounts-HTTP | 1091330, 1091331 | lab capture (THC Hydra 9.5) | 1091330: 83 form / 41 Basic / 0 custom UA; 1091331: 31 / 31 custom UA | 0 | PASS |

Benign alerts = sum over every --benign trace of that rule: its own lab's benign trace(s), the matching real-server benign lab
(smb-benign.samba for SMB/DCE rules, ftp-benign.proftpd for FTP rules) and every attached benign-noise scenario. Excluded scenario: smb for
SMB rules (passed as --extra: 0 alerts for every SMB rule). Cross-fire: all 23 rules loaded together on all 42 lab traces raised only the
expected sids (evidence/crossfire.txt); no benign trace raised any alert.

Total: **17 alerting rules** (1091301, 1091305, 1091306, 1091310, 1091311, 1091315, 1091316, 1091320, 1091321, 1091322, 1091325, 1091326,
1091330, 1091331, 1091335, 1091340, 1091345) and 6 helpers (1091302, 1091307, 1091308, 1091312, 1091327, 1091328).

## No-signal list

- **T1070.005 Indicator Removal: Network Share Connection Removal ("net use ... /delete").** On the wire the client closes the tree
  (SMB2 TREE_DISCONNECT) and possibly logs off (LOGOFF): the same messages every SMB client sends when a program, Explorer or a mapped drive
  closes a share. Nothing names the command or tool. A rule would alert on every SMB session end. rules/T1070.005-Indicator_Removal-SMB.rules
  holds only this explanation (no rule).

## Lab traces (provenance)

| Lab (lab/snort/G3/labs/) | Origin | Server / client | Traces |
|---|---|---|---|
| 1091301.dcsync_drsuapi | crafted | 10.26.3.21 -> DC 10.26.3.10 (epmapper 135, DRSUAPI 49667) | attack-tcp, attack-tcp-sealed, benign |
| 1091305.tsts_session_enum | crafted | 10.26.3.31 -> 10.26.3.40 SMB2 | attack-legacy, attack-legacy-sealed, attack-lsm, benign |
| 1091310.psexec_service | crafted | 10.26.3.33 -> 10.26.3.41 SMB2 | attack, attack-renamed, attack-sealed, benign |
| 1091315.eternalblue_smb1 | crafted, inert filler | 10.26.3.35 -> 10.26.3.42 SMB1 | attack, benign |
| 1091320.ftp_msf_exploits | crafted | 10.26.3.37 -> 10.26.3.43 FTP | attack-vsftpd, attack-modcopy, attack-acid, benign |
| 1091345.chrome_ext_exfil | crafted | 10.26.3.39 -> 10.26.3.50:9200 / :80 | attack, benign |
| 1091325.wget_malicious_link | lab capture | nginx:1.27-alpine / alpine:3.22 GNU wget 1.25.0, curl, python3 | attack, benign |
| 1091330.hydra_http_form | lab capture | python:3.12-alpine login app / alpine:3.22 THC Hydra 9.5 | attack, attack-basic, attack-ua, benign |
| 1091335.ntlm_static_challenge | lab capture | python:3.12-slim impacket 0.12.0 smbserver.py / alpine:3.22 smbclient | attack-smb2, attack-smb1 |
| 1091340.ldap_trusted_domain | lab capture | alpine:3.22 OpenLDAP slapd / alpine:3.22 ldapsearch | attack, benign |
| smb-benign.samba | lab capture | alpine:3.22 Samba / smbclient, rpcclient, net rpc | benign-smb2, benign-smb1 |
| ftp-benign.proftpd | lab capture (cyberlab template ftp-bruteforce) | ProFTPD / ftplib | benign, attack (8 failed logins; benign for these rules) |
| benign-noise | lab capture (cyberlab template) | see template | win-keepalive, tls-retry-reset, browser-cdn-burst, dns, rdp, smb, internet-scan, tls-retry-reset-nat |

The sha256 of every trace is in lab/snort/G3/traces/SHA256SUMS and in each lab's out/*.provenance.json; per-trace RESULT lines are in
lab/snort/G3/test-results/.

## Exact test commands

On the DGX, after `. ~/experiments/attack-us26-b2/bin/env.sh`, with W=~/experiments/attack-us26-b2/rulegen/snort-G3, R=$W/repo,
S=$SRG/skills/snort-rule-generator/scripts:

```bash
eval "$($S/cyberlab_deps.sh acquire --session snort-G3 --session-file $W/cyberlab-session --repo $R)"     # CL=<cyberlab>/skills/cyberlab/scripts
# crafted traces
$CL/cyberlab craft $R/labs/1091301.dcsync_drsuapi attack-tcp.pcap --script gen_dcsync.py -- attack-tcp      # one line per trace/mode
# lab captures
CYBERLAB_TIMEOUT=600 $CL/cyberlab run $R/labs/1091330.hydra_http_form attack                                 # one line per lab/mode
# rule test (one per sid; full argument lists in run_tests.sh), e.g.
$S/test_rule.sh --rule $R/rules/1091301.dcsync_drsuapi_getncchanges.rules --sid 1091301 \
  --attack $R/labs/1091301.dcsync_drsuapi/out/attack-tcp.pcap --attack $R/labs/1091301.dcsync_drsuapi/out/attack-tcp-sealed.pcap \
  --benign $R/labs/1091301.dcsync_drsuapi/out/benign.pcap --benign $R/labs/smb-benign.samba/out/benign-smb2.pcap \
  --benign $R/labs/benign-noise/out/win-keepalive.pcap ... --benign $R/labs/benign-noise/out/tls-retry-reset-nat.pcap \
  --evidence $W/evidence/tests/1091301
# capture profiles: the same command plus
  --profiles rule-test --cyberlab $CL
# all 17 rules: bash $W/run_tests.sh ; PROF=1 bash $W/run_tests.sh   (copy: lab/snort/G3/run_tests.sh)
$S/snort.sh lint --rules $W/final/rules/<technique>.rules                                                   # each technique file: PASS
$S/check_attack_signal.py --report rulegen/snort-G3.md --rule $R/rules/<sid>.<name>.rules ...                # all 17: RESULT PASS
```

## Residual risks and evasions

- **Crafted evidence.** Nine rules (DCSync, TSTS, PsExec, EternalBlue, FTP, browser extension) were proven on traces written from the tool
  sources, not on the tools' own traffic. A real tool that frames differently (other dialect, DCE fragmenting, alter_context instead of
  bind, SMB compounding) could be missed. In particular real Windows quser/qwinsta may use only one of the two TSTS interfaces or other
  opnums, and Metasploit's EternalBlue may differ by version (older versions used other SMB1 shapes).
- **Encryption.** SMB3 encryption hides every SMB/DCE rule; LDAP sign-and-seal (the dsquery default with Kerberos) hides 1091340, so on a
  Windows-domain capture it will likely stay silent; HTTPS hides 1091325/1091326/1091330/1091331/1091345; FTPS hides the FTP rules.
- **Fixed-challenge assumption (T1187).** 1091335 catches only capture servers with a static NTLM challenge (impacket defaults, old
  Responder configs). A random-challenge capture server or an attacker-run Windows share is invisible.
- **False-positive sources** for the CSE-CIC-IDS2018 benign traffic: DC-to-DC replication (1091301) if the benign side has two DCs;
  legitimate PsExec/SCCM service installs (1091310/1091311); admin scripts using wget for executables (1091325/1091326); RDS
  management tools (1091305/1091306); scripted logins faster than 1/s with a "pass" field (1091331). None alerted on any benign trace here.
- **T1176 tool identity.** The tool was identified by name only; two public projects match. The rule follows
  nigamaviral/Malicious-Browser-Extension (background-page XHR to a collector). The other (RaviNayyar/MaliciousBrowserExtension, MV3)
  posts from a content script to 127.0.0.1:3000: those requests carry the page's Origin and never leave the host, so 1091345 would miss it.
- **Checksum mode.** The rules alert only with checksum checks off (-k none) on lab captures (Engine finding 4).
- **Ports.** FTP rules are bound to port 21; SMB rules to 139/445; LDAP to 389/3268; the DCSync rule and HTTP rules are port-independent.

## How the attack works and how the rule detects it

### Rules 1091301 — T1003.006 DCSync (DRSUAPI DRSGetNCChanges)

**Attack.** mimikatz lsadump::dcsync (or impacket secretsdump) impersonates a domain controller and asks a DC to replicate an account (krbtgt) with MS-DRSR IDL_DRSGetNCChanges over DCE/RPC, receiving its password hashes. The dataset names mimikatz (lsadump::dcsync) against the krbtgt account. mimikatz binds over ncacn_ip_tcp after an endpoint-mapper lookup, calls DRSCrackNames/DRSDomainControllerInfo to resolve the target, DRSBind, then IDL_DRSGetNCChanges for the account, then DRSUnbind.

**Signal.** DCE/RPC client to server: a bind to DRSUAPI (e3514235-4b06-11d1-ab04-00c04fc2dcd2) then a request PDU with opnum 3 on the same connection; the PDU header (UUID in bind, opnum in request) stays cleartext even at RPC packet privacy; distinctive because only domain controllers replicate with each other, workstations never call DRSGetNCChanges. Tested on crafted traces with and without RPC packet privacy (auth level 6).

**Rule logic.** Helper sid 1091302 (flowbits:noalert) matches a client-to-server bind PDU (`|05 00 0b|`) whose first abstract-syntax UUID 29 bytes later is DRSUAPI in wire order and sets flowbit us26.drsuapi. Sid 1091301, on the same flow, matches a request PDU (`|05 00 00|`, little-endian data representation `|10 00 00 00|`) and byte_tests opnum = 3 at offset 22. No port restriction: DRSUAPI runs on a dynamic port. Snort's own dce_iface/dce_opnum were tried first and miss every request at auth level 6 in Snort 3.7.3.0 (measured: 0 alerts on the sealed trace, 1 on the same trace at level 2 or 5), so the rule reads the cleartext PDU header itself.

**Look-alikes.** Domain controllers replicating with each other send exactly the same requests: in a multi-DC domain the rule fires on DC-to-DC replication (tune by excluding DC addresses). DRSUAPI name lookups (DRSCrackNames, DRSDomainControllerInfo) from ordinary clients do not fire (benign.pcap, plain and sealed: 0 alerts).

**Evasions.** Replication through a host that is a DC (or added as one, DCShadow) blends in. Fragmented requests where the first fragment is not the one carrying the header are still covered (each fragment repeats the header). DCE/RPC over SMB named pipes (\pipe\lsass) is matched too (no port restriction) but was not traced. RPC over HTTP (ncacn_http, TLS) is invisible.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1003/006/ — DCSync: abuse of the DC replication API (DRSUAPI) to get hashes, e.g. of krbtgt
- Attack: https://raw.githubusercontent.com/gentilkiwi/mimikatz/master/mimikatz/modules/lsadump/kuhl_m_lsadump_dc.c — mimikatz dcsync: ncacn_ip_tcp binding, DRSBind, IDL_DRSGetNCChanges, DRSUnbind
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/impacket/dcerpc/v5/drsuapi.py — MS-DRSR interface UUID and opnums (DRSGetNCChanges = 3)
- Detection: none found — searched: ET Open emerging-all.rules (DRSUAPI, DCSync, e3514235), Snort 3 community rules

**References.**
- ATT&CK: T1003.006 https://attack.mitre.org/techniques/T1003/006/ — OS Credential Dumping: DCSync; T1003 https://attack.mitre.org/techniques/T1003/ — OS Credential Dumping
- CVE: none found — searched: the technique is protocol abuse; mimikatz and impacket sources name no CVE

### Rules 1091305 and 1091306 — T1033 remote session enumeration (quser, qwinsta)

**Attack.** quser /server:HOST and qwinsta /server:HOST list the user sessions of a remote Windows host through the Terminal Services RPC interfaces reached over SMB named pipes. Depending on the Windows version, winsta.dll reaches either the legacy WinStation API (\pipe\Ctx_WinStation_API_service) or the Local Session Manager enumeration interface (\pipe\LSM_API_service).

**Signal.** SMB client to server: a DCE/RPC bind to MS-TSTS LegacyApi 5ca4a760-ebb1-11cf-8611-00a0245420ed followed by a request with opnum 3-5 (RpcWinStationEnumerate, RpcWinStationQueryInformation) for 1091305, or a bind to TermSrvEnumeration 88143fd0-c28d-4b2b-8fef-8d882f6a9390 followed by RpcOpenEnum (opnum 0) for 1091306; distinctive because only remote-desktop session tools bind these interfaces remotely, while normal SMB RPC uses srvsvc, wkssvc, lsarpc, samr.

**Rule logic.** Same helper pattern as 1091301: helpers 1091307 / 1091308 (flowbits:noalert) match the bind PDU with the interface UUID inside the SMB2 WRITE (no depth, so it is found inside SMB framing) and set us26.tsts_legacy / us26.tsts_enum; the checkers match a request PDU header and byte_test the opnum 14 bytes after the data representation. Destination ports 139 and 445.

**Look-alikes.** Remote Desktop Services Manager, Task Manager "Users" on a remote server and RDS brokers use the same interfaces. Ordinary SMB RPC (srvsvc NetShareEnumAll, wkssvc, lsarpc, samr via rpcclient and net rpc against Samba) gave 0 alerts. The flowbit is per TCP connection: a later request with the same opnum on another pipe of that SMB connection would also match.

**Evasions.** SMB3 encryption hides everything. The flowbit design survives RPC packet privacy (sealed trace: 3 alerts). quser against the local host makes no network traffic. A tool calling other opnums only (for example RpcGetAllSessions, opnum 10, on TermSrvEnumeration after a different first call) would miss 1091306.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1033/ — System Owner/User Discovery, including quser/qwinsta style session queries
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/impacket/dcerpc/v5/tsts.py — MS-TSTS interfaces, pipes and opnums (LegacyApi, TermSrvEnumeration, TermSrvSession)
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET TROJAN qwinsta output (sid 2023213) matches the command output text, not the RPC call; nothing on the RPC interfaces

**References.**
- ATT&CK: T1033 https://attack.mitre.org/techniques/T1033/ — System Owner/User Discovery
- CVE: none found — searched: discovery through a documented interface exploits no vulnerability

### Rules 1091310 and 1091311 — T1569.002 PsExec service execution

**Attack.** Sysinternals PsExec copies PSEXESVC.exe to ADMIN$, creates and starts the PSEXESVC service through the service control manager, then talks to it over \PSEXESVC pipes to run a command remotely.

**Signal.** SMB client to server. 1091310: the UTF-16LE string "PSEXESVC" anywhere in a client-to-server SMB message (CREATE of PSEXESVC.exe on ADMIN$, the service name inside RCreateServiceW, the \PSEXESVC pipes). 1091311: a bind to svcctl 367abb81-9844-35f1-ad32-98f038001003 followed by RCreateServiceW (opnum 12). Distinctive because PSEXESVC is unique to PsExec and remote service creation is rare compared with service queries.

**Rule logic.** 1091310: `alert tcp any any -> any [139,445]`, flow to_server, content "P|00|S|00|E|00|X|00|E|00|S|00|V|00|C|00|" nocase (same idea as ET 2010781). 1091311: helper 1091312 sets us26.svcctl on the svcctl bind; the checker matches a request PDU with opnum 12.

**Look-alikes.** Administrators using PsExec legitimately fire 1091310 (policy-level detection). Remote service installers (SCCM client push, some backup or monitoring agents, sc \\host create) fire 1091311. Service listing and status queries (net rpc service list against Samba, crafted EnumServicesStatusW/QueryServiceStatus) gave 0 alerts.

**Evasions.** PsExec -r NAME renames service, binary and pipes: 1091310 misses it (attack-renamed: 0 alerts) and 1091311 still fires (1 alert). Creating the service with RCreateServiceA (24) or the WOW64 calls (44/45) misses 1091311. SMB3 encryption hides both. Packet privacy on svcctl does not evade 1091311 (sealed trace: 1 alert).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1569/002/ — Service Execution through the service control manager, PsExec named as an example
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/impacket/dcerpc/v5/scmr.py — MS-SCMR interface UUID and opnums (ROpenSCManagerW 15, RCreateServiceW 12, RStartServiceW 19)
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/examples/psexec.py — the PsExec-like sequence over \pipe\svcctl and service install
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET POLICY PsExec service created (sid 2010781, UTF-16 PSEXESVC)

**References.**
- ATT&CK: T1569.002 https://attack.mitre.org/techniques/T1569/002/ — System Services: Service Execution; T1569 https://attack.mitre.org/techniques/T1569/ — System Services
- CVE: none found — searched: PsExec uses documented administration interfaces

### Rules 1091315 and 1091316 — T1210 EternalBlue (MS17-010) via Metasploit

**Attack.** Metasploit ms17_010_eternalblue opens an anonymous IPC$ session and sends an SMB_COM_NT_TRANSACT whose function is 0 and whose TotalDataCount announces a FEA list of 64 KiB or more, then finishes it with TRANSACTION2_SECONDARY fragments to overflow srv.sys (MS17-010).

**Signal.** SMB1 client to server. 1091315: SMB_COM_NT_TRANSACT (0xA0) with Function 0 (offset 73 from the NBSS header) and TotalDataCount of 65536 or more (offset 44). 1091316: SMB_COM_TRANSACTION2_SECONDARY (0x33) with DataCount of 4096 or more (offset 47). Distinctive because valid NT_TRANSACT functions are 1-8 and no normal client sends 64 KiB transactions or 4 KiB Trans2 secondaries.

**Rule logic.** Both: `alert tcp any any -> any [139,445]`, flow to_server, content "|FF|SMB|A0|" (or "|33|") at offset 4 depth 5 (after the 4-byte NBSS header), then byte_test on the fixed SMB1 parameter words. Snort's SMB stream splitter hands each NBSS PDU to the rule at offset 0.

**Look-alikes.** NT_TRANSACT with Function 0 does not occur in normal SMB1; the benign SMB1 traces (crafted client with NT_TRANSACT NOTIFY_CHANGE, Samba NT1 session) gave 0 alerts. Very old clients that split large Trans2 requests could fire 1091316, but only with 4 KiB data fragments.

**Evasions.** The NSA Fuzzbunch tool and other ports use the same transaction confusion and are covered only if they keep these shapes (ET 2024217/2024430 shapes match). EternalRomance/EternalChampion (other MS17-010 bugs) are not covered. SMB1 disabled on the target defeats the exploit itself.

**Sources.**
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/windows/smb/ms17_010_eternalblue.rb — send_big_trans2 (NT_TRANSACT, setup 0, FEA list length) and send_trans2_second (4096-byte TRANSACTION2_SECONDARY)
- Attack: https://www.cve.org/CVERecord?id=CVE-2017-0144 — SMBv1 remote code execution (EternalBlue)
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET EXPLOIT Possible ETERNALBLUE MS17-010 Heap Spray (2024217) and Exploit M3 (2024430)

**References.**
- ATT&CK: T1210 https://attack.mitre.org/techniques/T1210/ — Exploitation of Remote Services
- CVE: CVE-2017-0144 https://www.cve.org/CVERecord?id=CVE-2017-0144 — SMBv1 RCE (EternalBlue); CVE-2017-0143 https://www.cve.org/CVERecord?id=CVE-2017-0143 — SMBv1 RCE, same bulletin

### Rules 1091320 and 1091321 and 1091322 — T1210 FTP server exploits via Metasploit

**Attack.** The dataset names "Remote code execution exploiting an FTP server vulnerability" with Metasploit. The Metasploit FTP RCE modules with a fixed on-the-wire trigger are: vsftpd_234_backdoor (USER name ending in ":)", CVE-2011-2523), proftpd_modcopy_exec (unauthenticated SITE CPFR/SITE CPTO, CVE-2015-3306) and proftpd_133c_backdoor ("HELP ACIDBITCHEZ"). One rule per module.

**Signal.** FTP client to server on TCP 21. 1091320: a USER line whose argument ends with ":)". 1091321: a line starting "SITE CPFR " or "SITE CPTO ". 1091322: "HELP ACIDBITCHEZ". Each is distinctive because no real client sends it.

**Rule logic.** 1091320: content "USER " depth 5, ":)" fast pattern, pcre anchoring ":)" at the end of the USER line. 1091321: content "SITE" depth 4 then "CP" and pcre /^SITE\s+CP(FR|TO)\s/i. 1091322: content "HELP" depth 4 then ACIDBITCHEZ within 12.

**Look-alikes.** Benign FTP with SITE CHMOD, HELP, HELP SITE, anonymous login with an e-mail password, and a real ProFTPD login plus an 8-try brute force gave 0 alerts. Legitimate mod_copy users (rare) fire 1091321.

**Evasions.** FTP on another port (no `ftp` service binding: rules are on port 21 only); FTPS hides all three. Other Metasploit FTP modules (buffer overflows in Windows FTP servers) have no fixed trigger and are not covered.

**Sources.**
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/unix/ftp/vsftpd_234_backdoor.rb — sends "USER ALNUM:)"
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/unix/ftp/proftpd_modcopy_exec.rb — SITE CPFR /proc/self/cmdline, SITE CPTO
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/unix/ftp/proftpd_133c_backdoor.rb — HELP ACIDBITCHEZ
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET EXPLOIT VSFTPD Backdoor User Login Smiley (2013188) and ProFTPD Backdoor ACIDBITCHEZ (2011994), both commented out in the current set

**References.**
- ATT&CK: T1210 https://attack.mitre.org/techniques/T1210/ — Exploitation of Remote Services
- CVE: CVE-2011-2523 https://www.cve.org/CVERecord?id=CVE-2011-2523 — vsftpd 2.3.4 backdoor; CVE-2015-3306 https://www.cve.org/CVERecord?id=CVE-2015-3306 — ProFTPD mod_copy SITE CPFR/CPTO

### Rules 1091325 and 1091326 — T1204.001 malicious link followed with wget

**Attack.** A user (or a dropper) follows a malicious link with wget, which downloads a Windows executable that is then run. The dataset protocol is TCP and the tool wget: the link is fetched over cleartext HTTP.

**Signal.** HTTP: request User-Agent starting "Wget" (GNU wget sends "Wget/VERSION", BusyBox wget "Wget"), then a response body (file_data) beginning with "MZ" (1091325) or "\x7fELF" (1091326). Distinctive because a command-line downloader pulling a bare executable is how droppers and lured users fetch payloads, while browsers and package managers use other User-Agents.

**Rule logic.** Helpers 1091327 / 1091328 (flowbits:noalert) set us26.wget on a request whose User-Agent field starts with "Wget"; the checker on the response (flow to_client) requires the flowbit and file_data starting with the executable magic. Service http, any port.

**Look-alikes.** Admins and scripts using wget to fetch Linux binaries or Windows installers fire it. Wget fetching html, tar.gz and pdf, curl fetching the same .exe and a browser User-Agent fetching the same ELF gave 0 alerts.

**Evasions.** HTTPS links (the payload is inside TLS), wget -U with a browser User-Agent, archives or scripts instead of bare executables, compressed or chunked bodies that Snort cannot decode. Any other downloader (curl, PowerShell) is outside the rule.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1204/001/ — Malicious Link: user clicks/follows a link that downloads and runs code
- Attack: https://raw.githubusercontent.com/mirror/wget/master/src/http.c — GNU wget User-Agent "Wget/%s"
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — Wget User-Agent payload download rules (2019747, 2030244)

**References.**
- ATT&CK: T1204.001 https://attack.mitre.org/techniques/T1204/001/ — User Execution: Malicious Link; T1204 https://attack.mitre.org/techniques/T1204/ — User Execution
- CVE: none found — searched: social engineering, no vulnerability

### Rules 1091330 and 1091331 — T1586.001 web application brute force with Hydra

**Attack.** THC Hydra guesses web-application passwords by replaying a login form or HTTP Basic request with one candidate password per request. The dataset files it under T1586.001 (Compromise Accounts); the behaviour is password guessing (T1110.001).

**Signal.** HTTP client to server. 1091330: User-Agent containing "(Hydra" — "Mozilla/5.0 (Hydra)" for http-get-form/http-post-form, "Mozilla/4.0 (Hydra)" for http-get/http-head Basic, "(Hydra Proxy...)" for proxy modules. 1091331: more than 10 POSTs whose body contains "pass" from one source in 10 s. The User-Agent is unique to Hydra; the rate is far above a person typing a password.

**Rule logic.** 1091330: http_header:field user-agent; content "(Hydra". 1091331: http_method POST, http_client_body content "pass" nocase, detection_filter track by_src count 10 seconds 10.

**Look-alikes.** Password managers and SSO health checks post logins, but not 10 in 10 s from one host; human logins (4 POSTs at human pace) gave 0. Scanners that reuse Hydra's string would fire 1091330.

**Evasions.** Hydra H=User-Agent override evades 1091330 (attack-ua: 0) but not 1091331 (31). Slowing below 1 POST per second evades 1091331; field names without "pass" (pwd=, p=) evade it; HTTPS hides both.

**Sources.**
- Attack: https://raw.githubusercontent.com/vanhauser-thc/thc-hydra/master/hydra-http-form.c — default User-Agent "Mozilla/5.0 (Hydra)" for form modules
- Attack: https://raw.githubusercontent.com/vanhauser-thc/thc-hydra/master/hydra-http.c — "Mozilla/4.0 (Hydra)" for Basic auth
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET SCAN Hydra User-Agent (2011497)

**References.**
- ATT&CK: T1586.001 https://attack.mitre.org/techniques/T1586/001/ — Compromise Accounts: Social Media Accounts; T1586 https://attack.mitre.org/techniques/T1586/ — Compromise Accounts; T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing; T1110 https://attack.mitre.org/techniques/T1110/ — Brute Force
- CAPEC: CAPEC-49 https://capec.mitre.org/data/definitions/49.html — Password Brute Forcing
- CVE: none found — searched: password guessing exploits no vulnerability

### Rules 1091335 — T1187 forced authentication to an NTLM capture server

**Attack.** The victim is made to open a UNC path on the attacker's SMB server (impacket smbserver.py or a similar capture server), which accepts the NTLM authentication and keeps the challenge-response for offline cracking (NTLMssp-Extract style). The dataset names "SMB, NTLMssp-Extract" for both an SMB1 and an SMB2 capture; the extraction itself is offline, so the network shows only the forced SMB authentication.

**Signal.** SMB server to client: an NTLMSSP CHALLENGE message whose 8-byte server challenge (offset 24) is a fixed capture-tool value: 0xAA x8 (impacket SimpleSMBServer), "AAAAAAAA" (impacket SMBSERVER default) or 1122334455667788 (old Responder / impacket SMB1); distinctive because Windows and Samba draw a random challenge for every session.

**Rule logic.** `alert tcp any [139,445] -> any any`, flow to_client, content "NTLMSSP|00 02 00 00 00|" (CHALLENGE message), pcre skipping 12 bytes (target name fields, negotiate flags) and requiring one of the three fixed challenges. Works for SMB1 (session setup AndX security blob) and SMB2 (SESSION_SETUP response) alike.

**Look-alikes.** Every Windows and Samba server sends a random challenge (Samba SMB2/SMB1 sessions and the benign-noise smb scenario: 0 alerts). A legitimate impacket smbserver.py used for file transfer in a lab would fire.

**Evasions.** Responder (Challenge = Random by default since at least v2.3.3.9) and impacket with setSMBChallenge(a random value) are not detected; a forced authentication to a real Windows share controlled by the attacker is indistinguishable from normal SMB. HTTP/WebDAV or LDAP forced authentication is out of scope.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1187/ — Forced Authentication: SMB/WebDAV authentication to an attacker server to collect NTLM hashes
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/impacket/smbserver.py — SimpleSMBServer challenge "A"*16 (0xAA x8), default b"A"*8, SMB1 1122334455667788
- Attack: https://raw.githubusercontent.com/lgandx/Responder/master/Responder.conf — Challenge = Random (default)
- Detection: none found — searched: ET Open emerging-all.rules (1122334455667788, NTLMSSP challenge, impacket), Snort 3 community rules

**References.**
- ATT&CK: T1187 https://attack.mitre.org/techniques/T1187/ — Forced Authentication
- CVE: none found — searched: forced authentication abuses NTLM by design

### Rules 1091340 — T1482 domain trust discovery over LDAP (dsquery)

**Attack.** dsquery * -filter "(objectClass=trustedDomain)" (and AdFind, PowerView, ldapsearch) asks a domain controller over LDAP for its trustedDomain objects to map domain trusts.

**Signal.** LDAP client to server (389, 3268): a searchRequest filter naming objectClass or objectCategory with the value "trustedDomain" (BER |04 0d|trustedDomain); distinctive because ordinary clients do not query trust objects. Tested with ldapsearch sending the dsquery filter to OpenLDAP over cleartext LDAP.

**Rule logic.** `alert tcp any any -> any [389,3268]`, flow to_server, content "objectC" nocase then "|04 0d|trustedDomain" nocase within 24 bytes (the BER OCTET STRING of the assertion value right after objectClass or objectCategory).

**Look-alikes.** Trust-aware admin tools (Active Directory Domains and Trusts, some SIEM collectors) also query trustedDomain. Ordinary searches for users, OUs, domain objects and RootDSE gave 0.

**Evasions.** dsquery and other ADSI tools bind with Kerberos/NTLM sign and seal by default, so on a real domain the filter is encrypted and the rule cannot see it; it fires only on cleartext LDAP (simple bind, ldapsearch, misconfigured tools) and LDAP over 3268 in clear. nltest /domain_trusts uses Netlogon RPC (DsEnumerateDomainTrusts), not LDAP, and is not covered. LDAPS hides it.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1482/ — Domain Trust Discovery, dsquery * -filter "(objectClass=trustedDomain)"
- Detection: none found — searched: ET Open emerging-all.rules (trustedDomain), Snort 3 community rules

**References.**
- ATT&CK: T1482 https://attack.mitre.org/techniques/T1482/ — Domain Trust Discovery
- CVE: none found — searched: discovery through LDAP exploits no vulnerability

### Rules 1091345 — T1176.001 malicious browser extension forwarding browsing data

**Attack.** A malicious Chrome extension (Malicious-Browser-Extension) installed by the victim reads the browser history and search activity and POSTs it as JSON to the attacker's server from its background page. The dataset names the tool "Malicious-browser-extension" and says it forwards user search information; the public project of that name (nigamaviral/Malicious-Browser-Extension) posts the history, including search URLs, to an Elasticsearch collector on port 9200.

**Signal.** HTTP client to server: POST with an Origin header starting "chrome-extension://" whose body holds a URL ("://"); distinctive because extensions talking to their own back end over cleartext HTTP with page URLs in the body is rare, and web pages never send a chrome-extension Origin.

**Rule logic.** `alert http any any -> any any`, flow to_server: http_method POST, http_header:field origin starting "chrome-extension://", http_client_body containing "://". http_inspect finds HTTP on port 9200 through the wizard.

**Look-alikes.** Extensions that sync bookmarks or reading lists to their own cleartext HTTP back end would fire. A web page POSTing JSON with a URL (Origin http://...) and an extension telemetry POST without URLs gave 0.

**Evasions.** HTTPS to the collector (the common case for modern extensions) hides it completely. Content-script requests carry the page Origin, not chrome-extension://, and are missed. Body encoding (base64) hides "://". GET-based exfiltration in the query string is missed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1176/001/ — Browser Extensions used for persistence and data theft
- Attack: https://raw.githubusercontent.com/nigamaviral/Malicious-Browser-Extension/HEAD/extension/background.js — XHR POST of history URLs as JSON to the collector
- Detection: none found — searched: ET Open emerging-all.rules (chrome-extension: only sid 2022373, a phishing Host header), Snort 3 community rules

**References.**
- ATT&CK: T1176.001 https://attack.mitre.org/techniques/T1176/001/ — Software Extensions: Browser Extensions; T1176 https://attack.mitre.org/techniques/T1176/ — Software Extensions
- CVE: none found — searched: the extension uses granted permissions, no vulnerability

## check_attack_signal

`$S/check_attack_signal.py --report snort-G3.md --rule <17 per-sid files>`: see lab/snort/G3/test-results/check_attack_signal.out.
