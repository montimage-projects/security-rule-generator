#!/usr/bin/env python3
r"""Crafted SMB1 traces with the EternalBlue (MS17-010) wire shape of Metasploit's
exploit/windows/smb/ms17_010_eternalblue.rb, for snort-G3 rules 1091315/1091316 (T1210).
Header shape only: anonymous IPC$ session, SMB_COM_NT_TRANSACT with Function 0 (setup 0x0000) and a
TotalDataCount of a >= 64 KiB FEA list (send_big_trans2: first fragment data.length % 4096), then
SMB_COM_TRANSACTION2_SECONDARY packets carrying the rest at 4096-byte displacements
(send_trans2_second, flags2 unicode 0, UID 2048 byte-swapped). The FEA "data" is an inert filler
(the 4-byte list size 0x10000 followed by 0x00 / 0x41 bytes): no FEA overflow structure, no
fake srvnet buffer, no shellcode. Modes: attack, benign (ordinary SMB1 client operations).
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wire import *
mode = sys.argv[1]; out = os.environ["OUT"]
pc = Pcap(); C, S = "10.26.3.35", "10.26.3.42"
if mode == "attack":
    total = 0x11000
    filler = struct.pack("<I", 0x10000) + b"\x00" * 0x2000 + b"\x41" * (total - 4 - 0x2000)
    t = TCP(pc, C, S, 50401, 445).open(); smb = SMB1(t)
    smb.negotiate(); smb.session_setup_anon(); smb.tree_connect("\\\\10.26.3.42\\IPC$")
    first = len(filler) % 4096
    smb.nt_trans(0, b"\x00" * 30, filler[:first], total)
    smb.flags2 = 0xc803
    sent = first
    while len(filler) - sent > 4096:
        smb.trans2_secondary(filler[sent:sent + 4096], sent, total); sent += 4096
    t2 = TCP(pc, C, S, 50402, 445).open(); smb2 = SMB1(t2)
    smb2.negotiate(); smb2.session_setup_anon(); smb2.tree_connect("\\\\10.26.3.42\\IPC$")
    smb2.nt_trans(0, b"\x00" * 30, filler[:first], total)
    smb.trans2_secondary(filler[sent:], sent, total)
    t2.close(); t.close()
elif mode == "benign":
    t = TCP(pc, C, S, 50411, 445).open(); smb = SMB1(t)
    smb.negotiate(); smb.session_setup_ntlmssp(b"\x8e\x21\x4c\x9a\x07\xd3\x55\x60"); smb.tree_connect("\\\\10.26.3.42\\IPC$")
    smb.trans2(0x0003, struct.pack("<H", 0x0105), b"")
    smb.tree_connect("\\\\10.26.3.42\\shared", service=b"A:\x00", tid=0x0801)
    smb.trans2(0x0001, struct.pack("<HHHHI", 0x16, 1366, 6, 0x0104, 0) + u16("\\*\x00"), b"")
    smb.trans2(0x0005, struct.pack("<HI", 0x0107, 0) + u16("\\reports\x00"), b"")
    smb.nt_trans(4, b"", b"", 0)
    smb.nt_create("\\reports\\q3.txt"); smb.close()
    t.close()
else:
    sys.exit("unknown mode " + mode)
pc.write(out)
