# Mission: Sysinternals PsExec remote service execution over SMB2 (PSEXESVC.exe copy to ADMIN$, svcctl RCreateServiceW/RStartServiceW, PSEXESVC pipes), and a benign remote service query
- Scope: remote service creation and PsExec artefacts over SMB2, for Suricata rules 1092350 and 1092351
- Consumer: suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh --attack/--benign for rules 1092350, 1092351
- Protocol: SMB2 and DCERPC over the svcctl named pipe, TCP 445
- Standards: T1569.002 System Services: Service Execution (attack.mitre.org); T1021.002 SMB/Windows Admin Shares (attack.mitre.org)
- Method: MS-SCMR (367abb81-9844-35f1-ad32-98f038001003 v2.0 on \PIPE\svcctl, ROpenSCManagerW 15, RCreateServiceW 12, RStartServiceW 19; Stamus lateral ruleset, ET Open svcctl rules) and the PsExec artefacts described by Hack The Box (service PSEXESVC, %SystemRoot%\PSEXESVC.exe, PSEXESVC-<host>-<pid>-stdin/stdout/stderr pipes) → gen.py writes the sequence
- Tool modes: PsExec = default service name PSEXESVC — HTB write-up; -r <name> renamed service — not traced: only the svcctl rule covers it
- Traces: attack.pcap — PsExec default: ADMIN$ write of PSEXESVC.exe, svcctl OpenSCManagerW, CreateServiceW("PSEXESVC"), StartServiceW, PSEXESVC control and std pipes; rules 1092350 and 1092351 fire
- Traces: benign.pcap: file read on a share and sc-style service query (OpenSCManagerW, OpenServiceW, QueryServiceStatus); both rules stay silent
- Generator: crafted — no runnable Windows server or tool in the lab (Windows-only protocol endpoints and offensive tools); the rules key on header fields and fixed byte markers of single messages, which a crafted trace carries deterministically. Timing and segmentation are not claimed.
- Destination: labs/t1569-psexec
- Out of scope: the service binary: the written file is an inert stand-in (MZ and zeros)

## Log
- 2026-12-05: suricata-G3 request → attack.pcap, benign.pcap
