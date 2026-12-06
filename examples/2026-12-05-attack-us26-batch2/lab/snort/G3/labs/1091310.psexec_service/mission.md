# Mission: PsExec-style remote service creation over SMB2 (crafted) and benign service listing
- Scope: crafted (synthetic) traces for Snort 3 rule(s) 1091310, 1091311 (issue #91 batch 2, group G3, T1569.002)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091310, 1091311
- Protocol: SMB2 on TCP 445: ADMIN$ file copy, \\pipe\\svcctl (MS-SCMR)
- Standards: T1569.002 System Services: Service Execution (attack.mitre.org/techniques/T1569/002/, fetched 2026-12-05); MS-SCMR via impacket scmr.py (367abb81-9844-35f1-ad32-98f038001003 v2.0: ROpenSCManagerW 15, RCreateServiceW 12, RStartServiceW 19, REnumServicesStatusW 14, ROpenServiceW 16, RQueryServiceStatus 6); ET Open sid 2010781 (PSEXESVC in SMB); no CVE
- Method: PsExec copies PSEXESVC.exe to ADMIN$, creates and starts service PSEXESVC through svcctl, then opens its \\PSEXESVC and -stdin/-stdout/-stderr pipes (impacket psexec.py/serviceinstall.py follow the same pattern with RemCom); the copied binary is an inert 512-byte placeholder ("MZ" + zeros)
- Traces: attack.pcap — PSEXESVC.exe copy to ADMIN$, svcctl OpenSCManagerW, CreateServiceW (PSEXESVC), StartServiceW, PSEXESVC pipes (mode attack)
- Traces: attack-renamed.pcap — the same with PsExec -r WinUpdSvc (no PSEXESVC string) (mode attack-renamed)
- Traces: attack-sealed.pcap — the attack trace with svcctl at RPC packet privacy (auth level 6) placeholder verifiers (mode attack-sealed)
- Traces: benign.pcap — svcctl OpenSCManagerW, EnumServicesStatusW, OpenServiceW, QueryServiceStatus, CloseServiceHandle, then a document copy to C$ (mode benign)
- Generator: crafted — single-message protocol markers (interface UUID, opnum, command, header field); no runnable benign implementation of the attack tool is used, and the evidence policy asks for inert traces; timing, rate and segmentation are not claimed
- Destination: labs/1091310.psexec_service in the scratch rules repo ~/experiments/attack-us26-b2/rulegen/snort-G3/repo; copied to examples/2026-12-05-attack-us26-batch2/lab/snort/G3/
- Out of scope: working exploit payloads, shellcode, real credentials, encrypted SMB3 sessions

## Log
- 2026-12-05: snort-G3 issue #91 batch 2 → attack.pcap, attack-renamed.pcap, attack-sealed.pcap, benign.pcap
