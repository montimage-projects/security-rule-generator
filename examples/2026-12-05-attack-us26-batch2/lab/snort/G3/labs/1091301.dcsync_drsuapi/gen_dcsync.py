#!/usr/bin/env python3
r"""Crafted DRSUAPI traces (MS-DRSR) for snort-G3 rule 1091301 (T1003.006 DCSync).
Modes: attack-tcp, attack-tcp-sealed, benign. Stub bodies are zero placeholders.
Method: mimikatz lsadump::dcsync (kuhl_m_lsadump_dc.c: ncacn_ip_tcp binding, DRSBind,
then IDL_DRSGetNCChanges, then IDL_DRSUnbind); opnums from impacket drsuapi.py
(DRSBind 0, DRSUnbind 1, DRSGetNCChanges 3, DRSCrackNames 12, DRSDomainControllerInfo 16).
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wire import *
DRS = "e3514235-4b06-11d1-ab04-00c04fc2dcd2"; EPM = "e1af8308-5d1f-11c9-91a4-08002b14a0fa"
mode = sys.argv[1]; out = os.environ["OUT"]
pc = Pcap()
C, DC = "10.26.3.21", "10.26.3.10"
def epm(cport):
    t = TCP(pc, C, DC, cport, 135).open()
    t.c(rpc_bind(1, EPM, (3, 0))); t.s(rpc_bind_ack(1, b"135\x00"))
    t.c(rpc_request(2, 3, b"\x00" * 76)); t.s(rpc_response(2, b"\x00" * 152))
    t.close()
def drs(cport, calls, level=0):
    t = TCP(pc, C, DC, cport, 49667).open()
    a = (lambda: sec_trailer(level)) if level else (lambda: b"")
    t.c(rpc_bind(1, DRS, (4, 0), auth=a())); t.s(rpc_bind_ack(1, b"49667\x00", auth=a()))
    cid = 2
    for op, ln, rl in calls:
        t.c(rpc_request(cid, op, b"\x00" * ln, auth=a())); t.s(rpc_response(cid, b"\x00" * rl, auth=a())); cid += 1
    t.close()
if mode in ("attack-tcp", "attack-tcp-sealed"):
    lvl = 6 if mode.endswith("sealed") else 0
    epm(50001)
    drs(50002, [(12, 96, 128), (16, 32, 256), (0, 72, 104), (3, 168, 1200), (3, 168, 1200), (1, 20, 24)], lvl)
elif mode == "benign":
    epm(50101)
    drs(50102, [(0, 72, 104), (12, 96, 128), (16, 32, 256), (1, 20, 24)])
    epm(50103)
    drs(50104, [(0, 72, 104), (12, 120, 160), (12, 120, 160), (1, 20, 24)], 6)
else:
    sys.exit("unknown mode " + mode)
pc.write(out)
