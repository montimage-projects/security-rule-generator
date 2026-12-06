# Mission: Ordinary SMB file and RPC use against a Samba server (benign for every SMB rule of G3)
- Scope: lab traces for Snort 3 rule(s) 1091305, 1091306, 1091310, 1091311, 1091315, 1091316, 1091335 (issue #91 batch 2, group G3)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091305, 1091306, 1091310, 1091311, 1091315, 1091316, 1091335
- Protocol: SMB2/3 and SMB1 on TCP 445
- Standards: MS-SMB2, MS-CIFS; benign counterpart for T1033, T1569.002, T1210, T1187 rules
- Method: real smbclient, rpcclient and net rpc against Samba: share listing, file get/put, srvsvc/lsarpc/samr queries, svcctl service listing
- Traces: benign-smb2.pcap (mode benign-smb2) — NTLM challenge from Samba; random challenge; file and pipe opens; RPC requests over SMB
- Traces: benign-smb1.pcap (mode benign-smb1) — SMB1 session setup; no TRANS2 secondary; file access
- Generator: lab — real client and server
- Server/client: victim alpine:3.22 samba; generator alpine:3.22 samba-client + samba-common-tools
- Destination: labs/smb-benign.samba in ~/experiments/attack-us26-b2/rulegen/snort-G3/repo; copied to examples/2026-12-05-attack-us26-batch2/lab/snort/G3/
- Out of scope: Windows-native clients (dsquery, PsExec, Explorer), encrypted variants

## Log
- 2026-12-05: snort-G3 issue #91 batch 2 → benign-smb2.pcap, benign-smb1.pcap
