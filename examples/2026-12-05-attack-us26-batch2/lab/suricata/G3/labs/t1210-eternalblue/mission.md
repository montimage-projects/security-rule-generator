# Mission: Metasploit MS17-010 EternalBlue wire markers on SMB1 (vulnerability check, DoublePulsar knock, NT_TRANSACT/TRANS2_SECONDARY exploit framing with zero data), and normal SMB1 transactions
- Scope: SMB1 transaction shapes of Metasploit ms17_010_eternalblue and smb_ms17_010, for Suricata rules 1092340, 1092341, 1092342
- Consumer: suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh --attack/--benign for rules 1092340, 1092341, 1092342
- Protocol: SMB1 over TCP 445
- Standards: T1210 Exploitation of Remote Services (attack.mitre.org); CVE-2017-0144 (cve.org)
- Method: rapid7/metasploit-framework ms17_010_eternalblue.rb (send_big_trans2: NT_TRANSACT, setup 0, TotalDataCount = FEA list size, then TRANS2_SECONDARY) and smb_ms17_010.rb (make_smb_trans_ms17_010: TRANSACTION PeekNamedPipe FID 0 \PIPE\, make_smb_trans2_doublepulsar: TRANS2 SESSION_SETUP MID 65); ET Open MS17-010 rules → gen.py writes the headers with all data bytes zero (no FEA list, no shellcode)
- Tool modes: Metasploit = check (smb_ms17_010 probe) and exploit (send_big_trans2) — module sources; grooming connections and the shellcode stage — not traced: payload
- Traces: attack-check.pcap — check: PeekNamedPipe FID 0 answered STATUS_INSUFF_SERVER_RESOURCES, DoublePulsar TRANS2 SESSION_SETUP; rules 1092341 and 1092342 fire
- Traces: attack-exploit.pcap — exploit framing: NT_TRANSACT function 0 with TotalDataCount 0x10FE8, 2 TRANS2_SECONDARY; rule 1092340 fires
- Traces: benign.pcap: RAP NetShareEnum (TRANSACTION on \PIPE\LANMAN), TRANS2 FIND_FIRST2, NT_TRANSACT NOTIFY_CHANGE; all three rules stay silent
- Generator: crafted — no runnable Windows server or tool in the lab (Windows-only protocol endpoints and offensive tools); the rules key on header fields and fixed byte markers of single messages, which a crafted trace carries deterministically. Timing and segmentation are not claimed.
- Destination: labs/t1210-eternalblue
- Out of scope: the FEA list overflow data, grooming and shellcode: every data byte is zero

## Log
- 2026-12-05: suricata-G3 request → attack-check.pcap, attack-exploit.pcap, benign.pcap
