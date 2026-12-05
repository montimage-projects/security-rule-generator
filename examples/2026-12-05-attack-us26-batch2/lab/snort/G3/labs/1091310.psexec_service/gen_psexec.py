#!/usr/bin/env python3
r"""Crafted PsExec-style remote service execution over SMB2 for snort-G3 rules 1091310/1091311
(T1569.002). Wire sequence after PsExec's public behaviour and impacket psexec.py/serviceinstall:
copy the service binary to ADMIN$, open \pipe\svcctl (MS-SCMR 367abb81-9844-35f1-ad32-98f038001003 v2.0),
ROpenSCManagerW (15), RCreateServiceW (12), RStartServiceW (19), then the tool's named pipes.
The "binary" is an inert 512-byte placeholder ("MZ" + zeros), not an executable.
Modes: attack (service PSEXESVC), attack-renamed (PsExec -r WinUpdSvc), benign (service listing).
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wire import *
mode = sys.argv[1]; out = os.environ["OUT"]
SCMR = "367abb81-9844-35f1-ad32-98f038001003"
pc = Pcap(); C, S = "10.26.3.33", "10.26.3.41"
t = TCP(pc, C, S, 50301, 445).open(); smb = SMB2(t)
smb.negotiate(); smb.session_setup()
def svc_stub(name, path):
    n = u16(name + "\x00"); p = u16(path + "\x00")
    return b"\x00" * 20 + struct.pack("<III", len(n)//2, 0, len(n)//2) + n + b"\x00" * ((4 - len(n) % 4) % 4) + \
           struct.pack("<IIII", 0x20000, len(n)//2, 0, len(n)//2) + n + b"\x00" * ((4 - len(n) % 4) % 4) + \
           struct.pack("<IIII", 0xF01FF, 0x10, 3, 0) + struct.pack("<III", len(p)//2, 0, len(p)//2) + p + b"\x00" * 24
if mode in ("attack", "attack-renamed", "attack-sealed"):
    name = "WinUpdSvc" if mode == "attack-renamed" else "PSEXESVC"
    lvl = 6 if mode == "attack-sealed" else 0
    smb.tree_connect("\\\\10.26.3.41\\ADMIN$", pipe=False, tid=2)
    f = smb.create(name + ".exe", disp=5, opts=0x44); smb.write(f, b"MZ" + b"\x00" * 510); smb.close(f)
    smb.tree_disconnect(); smb.tree_connect("\\\\10.26.3.41\\IPC$", tid=3)
    smb2_rpc_call(smb, "svcctl", SCMR, (2, 0), [(15, b"\x00" * 40, b"\x00" * 24),
        (12, svc_stub(name, "%SystemRoot%\\" + name + ".exe"), b"\x00" * 28),
        (19, b"\x00" * 28, b"\x00" * 4), (0, b"\x00" * 20, b"\x00" * 24)], level=lvl)
    for p in (name, name + "-WS01-4242-stdin", name + "-WS01-4242-stdout", name + "-WS01-4242-stderr"):
        f = smb.create(p); smb.close(f)
elif mode == "benign":
    smb.tree_connect("\\\\10.26.3.41\\IPC$", tid=3)
    smb2_rpc_call(smb, "svcctl", SCMR, (2, 0), [(15, b"\x00" * 40, b"\x00" * 24), (14, b"\x00" * 40, b"\x00" * 2000),
        (16, u16("Spooler\x00") + b"\x00" * 16, b"\x00" * 24), (6, b"\x00" * 20, b"\x00" * 32), (0, b"\x00" * 20, b"\x00" * 24)])
    smb.tree_disconnect(); smb.tree_connect("\\\\10.26.3.41\\C$", pipe=False, tid=4)
    f = smb.create("Users\\Public\\report.docx", disp=5, opts=0x44); smb.write(f, b"PK\x03\x04" + b"\x00" * 508); smb.close(f)
else:
    sys.exit("unknown mode " + mode)
smb.tree_disconnect(); smb.logoff(); t.close(); pc.write(out)
