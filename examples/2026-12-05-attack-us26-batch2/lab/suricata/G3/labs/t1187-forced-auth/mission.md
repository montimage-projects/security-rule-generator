# Mission: forced SMB authentication of an internal client to an outside server (NTLMSSP_AUTH over SMB1 and SMB2), and the same logon to an internal file server
- Scope: NTLM authentication over SMB leaving the internal network, for Suricata rule 1092380
- Consumer: suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh --attack/--benign for rules 1092380
- Protocol: SMB1 and SMB2 over TCP 445
- Standards: T1187 Forced Authentication (attack.mitre.org)
- Method: T1187 (a victim is made to authenticate over SMB to an attacker-controlled server, whose capture is then cracked with NTLMssp-Extract, which reads NTLMSSP type 2/3 messages from a pcap) → gen.py writes an SMB negotiate, NTLMSSP negotiate/challenge/authenticate session setup and tree connect; 198.51.100.66 (TEST-NET-2) stands for the outside attacker server
- Tool modes: NTLMssp-Extract = offline pcap parser (no traffic of its own) — its source; forcing vector — not traced: the dataset does not name it
- Traces: attack-smb2.pcap — SMB2 NTLM logon from 10.0.0.15 to 198.51.100.66; rule 1092380 fires
- Traces: attack-smb1.pcap — SMB1 NTLM logon to 198.51.100.66; rule 1092380 fires
- Traces: benign-smb2.pcap: the same SMB2 logon to the internal server 10.0.0.20; stays silent
- Traces: benign-smb1.pcap: the same SMB1 logon to 10.0.0.20; stays silent
- Generator: crafted — no runnable Windows server or tool in the lab (Windows-only protocol endpoints and offensive tools); the rules key on header fields and fixed byte markers of single messages, which a crafted trace carries deterministically. Timing and segmentation are not claimed.
- Destination: labs/t1187-forced-auth
- Out of scope: credentials: the NT response is a fixed filler pattern

## Log
- 2026-12-05: suricata-G3 request → attack-smb2.pcap, attack-smb1.pcap, benign-smb2.pcap, benign-smb1.pcap
