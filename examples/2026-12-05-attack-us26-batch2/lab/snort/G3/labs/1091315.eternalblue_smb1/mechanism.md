# Mechanism: EternalBlue (MS17-010) SMB1 transaction shape of the Metasploit module (crafted, inert) and benign SMB1

**Who is who:** client = 10.26.3.35 (attacker running the exploit); server = 10.26.3.42 (SMB1 server). Crafted traces: addresses are fixed by the generator.

rapid7/metasploit-framework modules/exploits/windows/smb/ms17_010_eternalblue.rb: send_big_trans2 sends SMB_COM_NT_TRANSACT with setup/function 0, 30 zero parameter bytes, TotalDataCount = FEA list length (>= 0x10000) and a first fragment of data.length % 4096 bytes; send_trans2_second sends the rest as SMB_COM_TRANSACTION2_SECONDARY 4096-byte fragments; a second connection repeats the NT_TRANSACT. Only the headers are faithful: the data is an inert filler (no FEA overflow entries, no srvnet buffer, no shellcode).

## attack.pcap
Roles: client = 10.26.3.35, server = 10.26.3.42

Crafted (synthetic) by `python3 gen_eternalblue.py attack` with wire.py frame builders: 2 connections: anonymous IPC$ session, NT_TRANSACT function 0 declaring a 0x11000-byte FEA list, 16 TRANSACTION2_SECONDARY fragments.

## benign.pcap
Roles: client = 10.26.3.35, server = 10.26.3.42

Crafted (synthetic) by `python3 gen_eternalblue.py benign` with wire.py frame builders: SMB1 session with NTLMSSP, IPC$ and a disk share, TRANS2 QUERY_FS_INFO, FIND_FIRST2, QUERY_PATH_INFO, NT_TRANSACT NOTIFY_CHANGE, NT_CREATE_ANDX, CLOSE.
