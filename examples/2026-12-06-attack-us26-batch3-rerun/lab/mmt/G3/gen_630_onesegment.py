#!/usr/bin/env python3
"""Crafted (synthetic) trace for rule 630: one Sandcat-style POST /beacon whose headers and
base64-JSON body share ONE TCP segment (Go net/http buffers a small body with its headers).
Inert: the JSON holds a lab paw and a fake result string. Usage: gen_630_onesegment.py OUT.pcap"""
import base64, json, struct, sys
def csum(b):
    if len(b) % 2: b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b)//2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return (~s) & 0xffff
CLI, SRV = bytes([198,51,100,66]), bytes([198,51,100,65])
def pkt(src, dst, sp, dp, seq, ack, flags, data=b''):
    tcp = struct.pack('!HHIIBBHHH', sp, dp, seq, ack, 5 << 4, flags, 64240, 0, 0) + data
    ph = src + dst + struct.pack('!BBH', 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack('!H', csum(ph + tcp)) + tcp[18:]
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]
    return b'\x02\x42\xc6\x33\x64\x41\x02\x42\xc6\x33\x64\x42\x08\x00' + ip + tcp
profile = {"paw": "labpaw01", "platform": "linux", "host": "lab-victim", "results": [{"id": "lab-link-1", "output": base64.b64encode(b"INERT-LAB-RESULT").decode(), "status": 0}]}
body = base64.b64encode(json.dumps(profile, separators=(',', ':')).encode())
req = (b"POST /beacon HTTP/1.1\r\nHost: victim\r\nUser-Agent: Go-http-client/1.1\r\nContent-Length: " + str(len(body)).encode() + b"\r\nAccept-Encoding: gzip\r\n\r\n" + body)
resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"
c, s, cs, ss = 40000, 80, 1000, 5000
frames = [pkt(CLI,SRV,c,s,cs,0,0x02), pkt(SRV,CLI,s,c,ss,cs+1,0x12), pkt(CLI,SRV,c,s,cs+1,ss+1,0x10),
          pkt(CLI,SRV,c,s,cs+1,ss+1,0x18,req), pkt(SRV,CLI,s,c,ss+1,cs+1+len(req),0x10),
          pkt(SRV,CLI,s,c,ss+1,cs+1+len(req),0x18,resp), pkt(CLI,SRV,c,s,cs+1+len(req),ss+1+len(resp),0x10)]
with open(sys.argv[1], 'wb') as f:
    f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for i, fr in enumerate(frames):
        f.write(struct.pack('<IIII', 1796545400, 1000 * i, len(fr), len(fr)) + fr)
