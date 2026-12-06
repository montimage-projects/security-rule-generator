# MMT rules for issue #91 batch 2, group G3 (writer mmt-G3)

Engine: MMT-Security 1.2.20 (a78a4fd) with MMT-DPI 1.10.3 (6a0afb46), image `attack-us26-b2/mmt:1.2.20` on the DGX (dgx-spark, Ubuntu 24.04 arm64), driven through the setup shim (`. ~/experiments/attack-us26-b2/bin/env.sh`, `mmt-test-rule` = the skill's `test_rule.sh`, `dpi-lookup`).
Skill: `mmt-rule-generator` v1.17.0 (DGX copy of the writers' clone `~/workspace/montimage-projects/srg-attack-us26-b2` at f0f4c4d, scripts copied read-only into the work dir as `S/`).
Run mode: **unattended**, once per technique. No push, PR, issue, commit or git change. Every build, capture and test ran on the DGX in `~/experiments/attack-us26-b2/rulegen/mmt-G3/`. Nothing MMT-related ran on the Mac.
cyberlab: local checkout `~/experiments/attack-us26-b2/cyberlab` (123cef8), acquired with `cyberlab_deps.sh acquire --session mmt-G3` (`SOURCE=local checkout`). No cyberlab mission was run (see *Evidence provenance*).

Rule ids: **360-371** (12 rules, rev 1; 372-379 unused). Files: `examples/2026-12-05-attack-us26-batch2/mmt-rules/36x.*.xml` and `37x.*.xml`.

## Fairness statement

- **Given:** the twelve capture names of group G3 with their one-line metadata from Attack_pcaps.csv (technique id, tactic, attack sentence, protocol, tool).
- **Looked at:**
  - ATT&CK pages fetched in this run with `fetch_intel.py`: T1003, T1003.006, T1033, T1070, T1070.005, T1176, T1187, T1204, T1204.001, T1210, T1482, T1569, T1569.002, T1586, T1586.001, T1110.001, T1021.002.
  - CVE records fetched in this run: CVE-2017-0144, CVE-2011-2523, CVE-2015-3306.
  - Tool and protocol sources:
    - impacket: `dcerpc/v5/drsuapi.py`, `tsts.py`, `scmr.py`, `smbserver.py`, `examples/tstool.py`, `examples/psexec.py`, `examples/secretsdump.py`.
    - mimikatz: `kuhl_m_lsadump_dc.c`.
    - Responder: `servers/SMB.py`, `settings.py`.
    - THC Hydra: `hydra-http.c`, `hydra-http-form.c`.
    - Metasploit: `ms17_010_eternalblue.rb`, `vsftpd_234_backdoor.rb`, `proftpd_modcopy_exec.rb`.
    - Microsoft Learn: PsExec, qwinsta, quser, dsquery *, net use.
    - GNU Wget manual.
    - RFC 4511.
    - The Open Group DCE 1.1 RPC chapter 12 (PDU encodings).
  - The public ET Open Suricata 7.0 ruleset, freshly downloaded into the work dir for reference only.
  - The batch-1 pilot bundle in this repository, for format and reuse only: the opening sections of `examples/2026-12-02-attack-us26/rulegen/mmt.md` and `mmt-rules/275.http_login_bruteforce.xml`, whose logic rule 371 reuses. No pilot scoring, detection or alert output was opened.
- **Not touched:**
  - Nothing under `~/datasets/`, `~/experiments/attack-us26-b2/repro`, or any `~/experiments/attack-us26*/` path other than my own work dir. No glob was run over those paths.
  - No CSE-CIC-IDS2018 pcap, CSV, flow label or paper table.
  - The setup notes were read only for the engine recipe.
  - The rules were tested only on traces generated in this run.

## Evidence provenance

- **Attack traces: crafted.** They come from `lab/mmt/G3/gen/gen.py`, Scapy 2.6.1 in a `python:3.12-slim` image I built (`attack-us26-b2/mmt-g3-gen:1`, `--network none`).
  - The generator uses a fixed seed and epoch. A second run into an empty directory reproduced every pcap byte for byte (`DETERMINISTIC`).
  - Each attack trace is a full TCP session (handshake, data, FIN) that carries the protocol messages the named tool sends, built from the tool sources above: DCE/RPC bind and request PDUs (cleartext and sealed with packet privacy), SMB2 CREATE/WRITE/IOCTL, NTLMSSP, SMB1 NT Trans/Trans2, LDAP BER, FTP and HTTP.
  - No exploit payload, shellcode or real credential material is in any trace. Stubs are random bytes.
  - The real offensive tools (mimikatz, Metasploit exploit modules, Hydra against a service, PsExec) were not run, as a deliberate scope choice. So **timing, rate and window behaviour is UNTESTED against the real tools**, and every rule is at most **PARTIAL** under the skill.
- **Benign traces:**
  - Per rule, a crafted look-alike trace with the same protocol and close field values. Examples: DRSUAPI DsBind/DsCrackNames and opnum 3 on srvsvc for 360; SCMR OpenSCManager/EnumServicesStatus/QueryServiceStatus and opnum 12 on samr for 369; a random NTLM challenge and an HTTP body of A characters for 362; NT Trans NOTIFY_CHANGE and CREATE with a large total for 366; LDAP searches for user, domain, cn=trustedDomainAdmins and the attribute trustedDomain for 367.
  - **realtools.benign.pcap, a lab capture with real benign tools**, from `lab/mmt/G3/realtools-benign/run.sh`. Two containers, Debian 12: Samba 4 smbd, slapd, vsftpd and python http.server on the server; smbclient, rpcclient, `net rpc service list/status`, ldapsearch, ftplib, wget and curl on the client. The capture holds 539 frames:
    - SMB2/3 with DCERPC srvsvc, samr, lsarpc and **svcctl** (a real SCMR bind plus enum/query opnums).
    - A failed SMB logon.
    - LDAP searches.
    - FTP with a password containing :).
    - wget of .html/.tar.gz, curl of setup.exe, and 3 form POSTs.
- **cyberlab:** I did not run the `benign-noise` default benign set. Its compose project starts about 12 containers, and the task caps me at 3 concurrent containers. The cyberlab *Profiles* row is `— (crafted traces, no cyberlab lab capture)`. A pcapng copy of every pcap (editcap in `cyberlab/tools:local`) was replayed instead, and every verdict stayed the same.
- **DPI:** smb, dcerpc, ldap and netbios expose only `p_payload` and statistics in this DPI build, with no command, opnum, uuid or filter fields, and there is no smb2 or ntlm protocol. So rules 360-362 and 366-369 are bounded `em_` scans of `tcp.p_payload`. That is a **WORKAROUND**, which also caps them at PARTIAL. See the DPI request below. Rules 363 and 370 use the dissected `http.user_agent` and `http.uri`. Rules 364 and 365 scan the FTP command line on TCP 21. Every attribute used printed OK in `dpi-lookup`, and `probe_attrs.sh` extracted `tcp.p_payload` on the SMB traces.
- `--valgrind` is not supported through the shim, so it is **UNTESTED**.

## Results per technique

| Capture (technique) | Rule ids | Evidence | Attack alerts | Benign alerts | Gate |
|---|---|---|---|---|---|
| T1003.006 OS_Credential_Dumping DCERPC (mimikatz DCSync, krbtgt) | **360** dcsync_drsuapi_getncchanges | crafted (cleartext + sealed DRSUAPI over ncacn_ip_tcp) | 2 (one per DRSGetNCChanges) | 0 look-alike, 0 realtools | PASS (status PARTIAL) |
| T1033 System_Owner DCERPC (quser, qwinsta) | **361** remote_session_enum_tsts | crafted (TermSrvEnumeration on LSM_API_service; sealed LegacyApi on Ctx_WinStation_API_service) | 2 (one per bind) | 0 / 0 | PASS (PARTIAL) |
| T1070.005 Indicator_Removal SMB (net use /delete) | no rule | — | — | — | no signal (below) |
| T1176 Browser_Extensions HTTP | no rule | — | — | — | no signal (below) |
| T1187 Forced_Authentication SMB1 | **362** ntlm_capture_server_fixed_challenge | crafted (SMB1 over 139, impacket-default server) | 1 | 0 / 0 | PASS (PARTIAL; generalisation risk) |
| T1187 Forced_Authentication SMB2 | **362** (same rule) | crafted (SMB2 over 445) | 1 | 0 / 0 | PASS (PARTIAL; generalisation risk) |
| T1204.001 User_Execution TCP (wget) | **363** wget_executable_download | crafted (.exe, .sh?id=, .ps1, .elf over HTTP) | 4 | 0 / 0 | PASS (PARTIAL) |
| T1210 Exploitation FTP (Metasploit) | **364** vsftpd_234_backdoor_user, **365** proftpd_modcopy_site_cpfr_cpto | crafted (msf command sequences) | 364: 1, 365: 4 | 0 / 0 | PASS (PARTIAL; which module was used is unknown) |
| T1210 Exploitation SMB (EternalBlue, Metasploit) | **366** smb1_eternalblue_nttrans_trans2_secondary | crafted (NT Trans fn 0, TotalData 0x10fe8, 4 Trans2 Secondary; no payload) | 1 | 0 / 0 | PASS (PARTIAL) |
| T1482 Domain_Trust_Discovery LDAP (dsquery) | **367** ldap_trusted_domain_query | crafted (objectClass on 389; objectCategory AND on 3268) | 2 | 0 / 0 | PASS (PARTIAL; sealed LDAP evades) |
| T1569.002 System_Services SVCCTL (PsExec) | **368** psexec_psexesvc_smb, **369** svcctl_remote_create_service | crafted (PSEXESVC.exe on ADMIN$, svcctl Open/Create/Start, PSEXESVC stdin pipe; renamed-service variant with sealed stub) | 368: 2 (0 on renamed, by design); 369: 1 + 1 | 0 / 0 (369 silent on the real Samba svcctl enum/query) | PASS (PARTIAL) |
| T1586.001 Compromise_Accounts HTTP (Hydra) | **370** hydra_http_user_agent, **371** http_login_bruteforce_distinct_passwords | crafted (16 http-post-form + 4 basic-auth attempts with Hydra UA; 16 attempts with a browser UA) | 370: 20 (0 on custom UA); 371: 1 + 1 | 0 / 0 | PASS (PARTIAL) |

**Total: 12 rules** (360-371).

Cross-rule matrix: all 12 rules were loaded together on all 22 pcaps. Every alert came from the intended rule. Rules 368 and 369 both fire on the PsExec trace; 370 and 371 both fire on the Hydra trace. Every benign trace, including realtools.benign.pcap, gave 0 alerts.

### No-signal list

- **T1070.005 (net use /delete):** deleting a share connection is local. On the wire it shows only as an ordinary SMB TREE_DISCONNECT/LOGOFF and TCP close, the same as any session ending, so no field tells it apart. No rule.
- **T1176 (Chrome extension forwarding search data):** the extension sends the user's searches over normal browser HTTP(S) to a server of the attacker's choosing. The metadata names no extension, endpoint or request format, and I found no stable public source for a "Malicious-browser-extension" wire format. A generic rule ("search terms in a URL to a remote host") would fire on ordinary browsing and hurt FPR. No rule.

## Residual risks and evasions

- **360 DCSync:**
  - Real domain-controller-to-domain-controller replication alerts too, so allow-list DC pairs at deployment.
  - Missed if the bind and the request travel on different TCP connections (not seen in mimikatz or impacket).
  - Missed if a DCE/RPC header is split across TCP segments, or if the traffic is RPC over HTTP or SMB3 encryption.
- **361:**
  - RD management consoles (Server Manager, RD Licensing or Broker tools) bind the same interfaces and alert.
  - SMB3-encrypted sessions hide the bind.
  - Over SMB1 Trans the bind is also found, since the rule scans the payload, but that path was not tested.
- **362:**
  - Detects only capture servers that keep impacket's fixed AAAAAAAA challenge. Responder uses a random challenge and is missed, as are a modified impacket and any real Windows or Samba server used as the capture target.
  - If the dataset's capture server was something else, this rule misses T1187 entirely. That is the largest generalisation risk in this group.
- **363:**
  - HTTPS downloads are invisible. The metadata says protocol TCP, which may mean HTTPS or a raw port.
  - A spoofed User-Agent (`wget -U`) or a URI without a telling extension (`/download?id=1`) evades it.
  - Linux admins fetching install.sh scripts with wget alert.
- **364/365:**
  - The capture says "an FTP server vulnerability" without naming the module. Only the vsftpd 2.3.4 backdoor and ProFTPD mod_copy were covered. Other Metasploit FTP exploits are missed, for example overflows in Windows FTP servers.
  - Legitimate SITE CPFR/CPTO use alerts.
- **366:**
  - Keyed on the Metasploit send_big_trans2 structure: NT Trans function 0 with a total of at least 64 KiB, followed by Trans2 Secondary.
  - Variants that send the FEA list with another first command are missed, as are NT Trans requests split across TCP segments before the Function field.
  - The DoublePulsar ping and the later SMB2 grooming packets are not used.
- **367:**
  - Windows ADSI and dsquery usually sign and seal LDAP with SASL/GSS-SPNEGO. A sealed search is invisible to any payload rule, so this rule sees only cleartext (simple-bind or unsigned) searches.
  - Substring filters (`objectClass=trusted*`), nltest /domain_trusts (Netlogon RPC) and LDAPS evade it.
- **368:** `psexec -r <name>` renames the service. In that case rule 369 still fires.
- **369:**
  - Software deployment tools that create services remotely alert (SCCM client push, some AV deployment).
  - SMB3 encryption hides it.
- **370:** `-H "User-Agent: ..."` or a custom header evades it, and rule 371 still covers that case.
- **371:**
  - 10 distinct passwords in 60 s is the threshold, so a slower guesser is missed.
  - Password fields with other names are missed.
  - The window and rate were tested only on crafted timing (0.01 s per attempt), not on a real Hydra run.
- **All rules:** the skill's `check/` integration (Step 7: add_check, regression) was not run. The batch has no mmt-security checkout and the output paths are restricted. Rule headers carry Attack/Signal/Sources/References/Thresholds/Evidence. `check_attack_signal.py --report` was not run, because there is no per-rule report.md (outputs are limited to this file).

## DPI request (not filed; unattended)

MMT-DPI 1.10.3 classifies `smb`, `dcerpc`, `ldap` and `netbios` but exposes no message fields. Requested attributes, which would replace the payload scans:
- `smb2.command`, `smb2.create_filename`, `smb1.command`, `smb1.nt_trans_function`, `smb1.total_data_count`
- `dcerpc.ptype`, `dcerpc.opnum`, `dcerpc.bind_uuid` (also for DCERPC carried inside SMB2 WRITE/IOCTL)
- `ntlmssp.message_type`, `ntlmssp.server_challenge`
- `ldap.operation`, `ldap.filter` (string form)

## Exact commands (on dgx-spark-remote)

```bash
W=~/experiments/attack-us26-b2/rulegen/mmt-G3; cd $W
. ~/experiments/attack-us26-b2/bin/env.sh
python3 S/fetch_intel.py <T-id|CVE-id> > intel/<id>.txt                      # every id cited
docker build -t attack-us26-b2/mmt-g3-gen:1 gen                              # python:3.12-slim + scapy 2.6.1
docker run --rm --network none --user $(id -u):$(id -g) -v $PWD:/w -w /w attack-us26-b2/mmt-g3-gen:1 python3 -I gen/gen.py pcap
bash labs/realtools-benign/run.sh && cp labs/realtools-benign/out/realtools.benign.pcap pcap/   # 2 containers, removed at the end
docker run --rm --network none -v $PWD:$PWD -w $PWD attack-us26-b2/mmt:1.2.20 xmllint --noout rules/*.xml
bash gen/run_tests.sh        # mmt-test-rule --rule rules/<id>.<name>.xml --id <id> --attack ... --benign ... --benign pcap/realtools.benign.pcap  (per rule; results/<id>.txt)
# pcapng replay: editcap -F pcapng (cyberlab/tools:local) then mmt-test-rule on the .pcapng pair (results/<id>.pcapng.txt)
# matrix: compile_rule matrix/rules/<id>.so rules/<id>.*.xml -Werror; mmt_sec_standalone -t pcap/<p>.pcap -f ./
```

Iteration log: the first test run failed 5 rules (361, 362, 366, 368, 369). The cause was a generator bug: the NetBIOS framing function dropped the SMB body, so the SMB traces carried only the 4-byte header. The fix was in gen.py, not in the rules. Before that, the skill lint flagged `<<` shifts in the embedded helpers, which were rewritten as multiplications. In the final run, every `mmt-test-rule` run printed sanity PASS, compile (-Werror) PASS, lint PASS, info PASS, runtime PASS on each trace, then **RESULT PASS**. Full outputs are in `lab/mmt/G3/results/`.

## Files

- `lab/mmt/G3/gen/`: `gen.py` (crafted trace generator), `Dockerfile` (generator image), `run_tests.sh`.
- `lab/mmt/G3/realtools-benign/`: `run.sh`, `Dockerfile.server`, `Dockerfile.client`, `client.log` (the real-tool benign lab).
- `lab/mmt/G3/pcap/`: 22 pcaps (21 crafted, plus realtools.benign.pcap at 98 KB; all under 100 KB) and `SHA256SUMS`. None holds dataset traffic.
- `lab/mmt/G3/results/`: test_rule output per rule, pcap and pcapng.
