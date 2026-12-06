# Mission: EternalBlue (MS17-010) SMB1 transaction shape of the Metasploit module (crafted, inert) and benign SMB1
- Scope: crafted (synthetic) traces for Snort 3 rule(s) 1091315, 1091316 (issue #91 batch 2, group G3, T1210)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091315, 1091316
- Protocol: SMB1 (NT LM 0.12) on TCP 445
- Standards: T1210 Exploitation of Remote Services (attack.mitre.org/techniques/T1210/, fetched 2026-12-05); CVE-2017-0144 and CVE-2017-0143 (cve.org, fetched 2026-12-05); ET Open 2024217/2024430 (Trans2 secondary heap spray shapes)
- Method: rapid7/metasploit-framework modules/exploits/windows/smb/ms17_010_eternalblue.rb: send_big_trans2 sends SMB_COM_NT_TRANSACT with setup/function 0, 30 zero parameter bytes, TotalDataCount = FEA list length (>= 0x10000) and a first fragment of data.length % 4096 bytes; send_trans2_second sends the rest as SMB_COM_TRANSACTION2_SECONDARY 4096-byte fragments; a second connection repeats the NT_TRANSACT. Only the headers are faithful: the data is an inert filler (no FEA overflow entries, no srvnet buffer, no shellcode)
- Traces: attack.pcap — 2 connections: anonymous IPC$ session, NT_TRANSACT function 0 declaring a 0x11000-byte FEA list, 16 TRANSACTION2_SECONDARY fragments (mode attack)
- Traces: benign.pcap — SMB1 session with NTLMSSP, IPC$ and a disk share, TRANS2 QUERY_FS_INFO, FIND_FIRST2, QUERY_PATH_INFO, NT_TRANSACT NOTIFY_CHANGE, NT_CREATE_ANDX, CLOSE (mode benign)
- Generator: crafted — single-message protocol markers (interface UUID, opnum, command, header field); no runnable benign implementation of the attack tool is used, and the evidence policy asks for inert traces; timing, rate and segmentation are not claimed
- Destination: labs/1091315.eternalblue_smb1 in the scratch rules repo ~/experiments/attack-us26-b2/rulegen/snort-G3/repo; copied to examples/2026-12-05-attack-us26-batch2/lab/snort/G3/
- Out of scope: working exploit payloads, shellcode, real credentials, encrypted SMB3 sessions

## Log
- 2026-12-05: snort-G3 issue #91 batch 2 → attack.pcap, benign.pcap
