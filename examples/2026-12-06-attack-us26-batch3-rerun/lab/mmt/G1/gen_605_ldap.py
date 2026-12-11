#!/usr/bin/env python3
"""Crafted LDAP searches for rule 605 (mmt-G1, US26 batch-3 re-run). Pure stdlib, no tool run.
PowerView-style GPO enumeration: base DC=lab,DC=test, wholeSubtree, filter (objectCategory=groupPolicyContainer)
(PowerView.ps1 @d943001a line 13060) -> gpo-powerview-style.pcap (expect >= 1 alert).
Logon-style read of one GPO: base CN={31B2F340-...},CN=Policies,CN=System,DC=lab,DC=test, baseObject,
filter (objectClass=*) -> gpo-base-read.pcap (expect 0 alerts). Labelled crafted: timing and framing are not real.
Usage: python3 -I gen_605_ldap.py <outdir>"""
import struct, sys, os

def tlv(tag, body):
    n = len(body)
    if n < 0x80: ln = bytes([n])
    elif n < 0x100: ln = bytes([0x81, n])
    else: ln = bytes([0x82, n >> 8, n & 0xff])
    return bytes([tag]) + ln + body

def integer(v): return tlv(0x02, bytes([v]))
def octet(s): return tlv(0x04, s.encode())
def enum(v): return tlv(0x0a, bytes([v]))

def bind(mid):
    op = tlv(0x60, integer(3) + octet("") + tlv(0x80, b""))
    return tlv(0x30, integer(mid) + op)

def search(mid, base, scope, flt, attrs):
    body = octet(base) + enum(scope) + enum(0) + integer(0) + integer(0) + tlv(0x01, b"\x00") + flt
    body += tlv(0x30, b"".join(octet(a) for a in attrs))
    return tlv(0x30, integer(mid) + tlv(0x63, body))

def eq(attr, val): return tlv(0xa3, octet(attr) + octet(val))
def present(attr): return tlv(0x87, attr.encode())
def unbind(mid): return tlv(0x30, integer(mid) + tlv(0x42, b""))

def csum(b):
    if len(b) % 2: b += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff

C, S = bytes([203, 0, 113, 111]), bytes([203, 0, 113, 100])
MC, MS = bytes.fromhex("020000000111"), bytes.fromhex("020000000100")

def frame(src, dst, sp, dp, seq, ack, flags, data=b""):
    tcp = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 5 << 4, flags, 64240, 0, 0) + data
    ph = src + dst + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", csum(ph + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    eth = (MS + MC if src == C else MC + MS) + b"\x08\x00"
    return eth + ip + tcp

def session(msgs, sport):
    out, cs, ss = [], 1000, 5000
    out.append(frame(C, S, sport, 389, cs, 0, 0x02)); cs += 1
    out.append(frame(S, C, 389, sport, ss, cs, 0x12)); ss += 1
    out.append(frame(C, S, sport, 389, cs, ss, 0x10))
    for m in msgs:
        out.append(frame(C, S, sport, 389, cs, ss, 0x18, m)); cs += len(m)
        out.append(frame(S, C, 389, sport, ss, cs, 0x10))
    out.append(frame(C, S, sport, 389, cs, ss, 0x11)); cs += 1
    out.append(frame(S, C, 389, sport, ss, cs, 0x11)); ss += 1
    out.append(frame(C, S, sport, 389, cs, ss, 0x10))
    return out

def write(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        t = 1796500000
        for i, fr in enumerate(frames):
            f.write(struct.pack("<IIII", t, i * 1000, len(fr), len(fr)) + fr)

out = sys.argv[1]
write(os.path.join(out, "gpo-powerview-style.pcap"), session([bind(1),
    search(2, "DC=lab,DC=test", 2, eq("objectCategory", "groupPolicyContainer"), ["displayname", "gpcfilesyspath"]),
    unbind(3)], 49801))
write(os.path.join(out, "gpo-base-read.pcap"), session([bind(1),
    search(2, "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=lab,DC=test", 0, present("objectClass"), ["gPCFileSysPath", "versionNumber"]),
    unbind(3)], 49802))
