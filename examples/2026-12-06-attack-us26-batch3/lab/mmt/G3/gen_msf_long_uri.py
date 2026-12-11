#!/usr/bin/env python3
# Crafted (label: crafted) HTTP trace with Meterpreter-style long URIs whose checksum8
# is INITW (92) and CONN (98), per uri_checksum.rb / Meterpreter-HTTP-Communication.md.
# Inert: the response bodies are fixed text; no stage or payload bytes.
import struct, random, sys
random.seed(17)
B64U = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-'
def uri_with_sum(target, length):
    while True:
        s = ''.join(random.choice(B64U) for _ in range(length))
        if sum(s.encode()) % 256 == target: return '/' + s
def csum(b):
    if len(b) % 2: b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b)//2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return (~s) & 0xffff
def ip2b(a): return bytes(int(x) for x in a.split('.'))
def pkt(src, dst, sp, dp, seq, ack, flags, data=b''):
    tcp = struct.pack('!HHIIBBHHH', sp, dp, seq, ack, 5 << 4, flags, 64240, 0, 0) + data
    ph = ip2b(src) + ip2b(dst) + struct.pack('!BBH', 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack('!H', csum(ph + tcp)) + tcp[18:]
    iph = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), random.randint(0, 65535), 0x4000, 64, 6, 0, ip2b(src), ip2b(dst))
    iph = iph[:10] + struct.pack('!H', csum(iph)) + iph[12:]
    eth = b'\x02\x00\x00\x00\x00\x02' + b'\x02\x00\x00\x00\x00\x01' + b'\x08\x00'
    return eth + iph + tcp
out = open(sys.argv[1], 'wb')
out.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
t = [1796540000.0]
def w(p):
    t[0] += 0.01; sec = int(t[0]); us = int((t[0] - sec) * 1e6)
    out.write(struct.pack('<IIII', sec, us, len(p), len(p))); out.write(p)
C, S = '198.51.100.166', '198.51.100.165'
reqs = [('GET', uri_with_sum(92, 40), 'INITW long'), ('POST', uri_with_sum(98, 50) + '/', 'CONN'), ('POST', uri_with_sum(98, 50) + '/', 'CONN')]
sp = 50100
for meth, uri, note in reqs:
    sp += 1; cs, ss = 1000, 5000
    w(pkt(C, S, sp, 80, cs, 0, 0x02)); w(pkt(S, C, 80, sp, ss, cs + 1, 0x12)); w(pkt(C, S, sp, 80, cs + 1, ss + 1, 0x10))
    body = b'INERT' if meth == 'POST' else b''
    req = ('%s %s HTTP/1.1\r\nHost: 198.51.100.165\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; Trident/7.0; rv:11.0) like Gecko\r\nContent-Length: %d\r\nConnection: Keep-Alive\r\n\r\n' % (meth, uri, len(body))).encode() + body
    w(pkt(C, S, sp, 80, cs + 1, ss + 1, 0x18, req))
    resp = b'HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 13\r\nConnection: close\r\n\r\nINERT-NO-STAGE'[:-1]
    w(pkt(S, C, 80, sp, ss + 1, cs + 1 + len(req), 0x18, resp))
    w(pkt(C, S, sp, 80, cs + 1 + len(req), ss + 1 + len(resp), 0x11)); w(pkt(S, C, 80, sp, ss + 1 + len(resp), cs + 2 + len(req), 0x11))
    w(pkt(C, S, sp, 80, cs + 2 + len(req), ss + 2 + len(resp), 0x10))
    print(meth, uri, note, sum(uri.strip('/').encode()) % 256)
out.close()
