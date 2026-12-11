#!/usr/bin/env python3
"""Crafted pcap for rule 626 (mmt-G2): one HTTP/1.1 exchange on TCP 80 where a browser opens the
Shadyantra exploit-kit landing URL /shadyantra/exploitselector.php (README of
beetlestance/Exploit-Kit---Shadyantra @ c1f083880a4e610182420a2a395398e30ff1204a, line 21).
Inert: the response is a plain HTML page with no exploit. Pure stdlib (no scapy).
Usage: python3 -I gen_shadyantra_landing.py <out.pcap>"""
import struct, sys
C, S = bytes([198,51,100,21]), bytes([198,51,100,20])
MC, MS = bytes.fromhex("020000000015"), bytes.fromhex("020000000014")
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b)//2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return (~s) & 0xffff
def pkt(src, dst, msrc, mdst, sp, dp, seq, ack, flags, payload=b""):
    tcp = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 5 << 4, flags, 64240, 0, 0) + payload
    ph = src + dst + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", csum(ph + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    return mdst + msrc + b"\x08\x00" + ip + tcp
req = (b"GET /shadyantra/exploitselector.php HTTP/1.1\r\nHost: victim\r\n"
       b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko\r\nAccept: */*\r\n\r\n")
body = b"<html><body><p>inert lab page</p></body></html>\n"
rsp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(body) + body
cs, ss, sp = 1000, 5000, 41000
P = [(C,S,MC,MS,sp,80,cs,0,0x02,b""), (S,C,MS,MC,80,sp,ss,cs+1,0x12,b""), (C,S,MC,MS,sp,80,cs+1,ss+1,0x10,b""),
     (C,S,MC,MS,sp,80,cs+1,ss+1,0x18,req), (S,C,MS,MC,80,sp,ss+1,cs+1+len(req),0x18,rsp),
     (C,S,MC,MS,sp,80,cs+1+len(req),ss+1+len(rsp),0x11,b""), (S,C,MS,MC,80,sp,ss+1+len(rsp),cs+2+len(req),0x11,b""),
     (C,S,MC,MS,sp,80,cs+2+len(req),ss+2+len(rsp),0x10,b"")]
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    t = 1796545000
    for i, p in enumerate(P):
        b = pkt(*p); f.write(struct.pack("<IIII", t, i * 1000, len(b), len(b)) + b)
