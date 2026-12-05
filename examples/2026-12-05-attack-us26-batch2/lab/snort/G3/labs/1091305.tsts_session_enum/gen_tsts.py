#!/usr/bin/env python3
r"""Crafted MS-TSTS session-enumeration traces over SMB2 named pipes for snort-G3 rules
1091305/1091306 (T1033, quser / qwinsta against a remote host).
Interfaces and opnums from impacket tsts.py (MS-TSTS): LegacyApi 5ca4a760-ebb1-11cf-8611-00a0245420ed
on \pipe\Ctx_WinStation_API_service (RpcWinStationOpenServer 0, CloseServer 1, Enumerate 3,
QueryInformation 5); TermSrvEnumeration 88143fd0-c28d-4b2b-8fef-8d882f6a9390 on \pipe\LSM_API_service
(RpcOpenEnum 0, RpcCloseEnum 1, RpcGetEnumResult 5); TermSrvSession 484809d6-4239-471b-b5bc-61df8c23ac48.
Benign: srvsvc / wkssvc / lsarpc calls and a file read on a share. Stubs are zero placeholders.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wire import *
mode = sys.argv[1]; out = os.environ["OUT"]
pc = Pcap(); C, S = "10.26.3.31", "10.26.3.40"
t = TCP(pc, C, S, 50201, 445).open(); smb = SMB2(t)
smb.negotiate(); smb.session_setup(); smb.tree_connect("\\\\10.26.3.40\\IPC$")
if mode in ("attack-legacy", "attack-legacy-sealed"):
    smb2_rpc_call(smb, "Ctx_WinStation_API_service", "5ca4a760-ebb1-11cf-8611-00a0245420ed", (1, 0),
                  [(0, b"\x00" * 24, b"\x00" * 24), (3, b"\x00" * 40, b"\x00" * 400), (5, b"\x00" * 48, b"\x00" * 1216),
                   (5, b"\x00" * 48, b"\x00" * 1216), (1, b"\x00" * 20, b"\x00" * 8)], level=6 if mode.endswith("sealed") else 0)
elif mode == "attack-lsm":
    smb2_rpc_call(smb, "LSM_API_service", "88143fd0-c28d-4b2b-8fef-8d882f6a9390", (1, 0),
                  [(0, b"\x00" * 4, b"\x00" * 24), (5, b"\x00" * 24, b"\x00" * 600), (1, b"\x00" * 20, b"\x00" * 24)])
    smb2_rpc_call(smb, "LSM_API_service", "484809d6-4239-471b-b5bc-61df8c23ac48", (1, 0),
                  [(0, b"\x00" * 12, b"\x00" * 24), (12, b"\x00" * 24, b"\x00" * 300), (1, b"\x00" * 20, b"\x00" * 24)])
elif mode == "benign":
    smb2_rpc_call(smb, "srvsvc", "4b324fc8-1670-01d3-1278-5a47bf6ee188", (3, 0), [(15, b"\x00" * 60, b"\x00" * 500)])
    smb2_rpc_call(smb, "wkssvc", "6bffd098-a112-3610-9833-46c3f87e345a", (1, 0), [(0, b"\x00" * 24, b"\x00" * 120)])
    smb2_rpc_call(smb, "lsarpc", "12345778-1234-abcd-ef00-0123456789ab", (0, 0), [(44, b"\x00" * 40, b"\x00" * 40), (7, b"\x00" * 24, b"\x00" * 80)])
    smb.tree_disconnect(); smb.tree_connect("\\\\10.26.3.40\\shared", pipe=False, tid=2)
    f = smb.create("reports\\q3.txt", disp=1, opts=0x60); smb.read(f, b"quarterly numbers\r\n" * 20); smb.close(f)
else:
    sys.exit("unknown mode " + mode)
smb.tree_disconnect(); smb.logoff(); t.close(); pc.write(out)
