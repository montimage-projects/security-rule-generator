#!/usr/bin/env python3
# Crafted (label: crafted) edge-case traces for rules 417 and 420.
#   msf_uri_edge.pcap : GET /<5-char base64url, checksum8 92> (short INITW) and POST /<27-char, checksum8 98>/ (shortest UUID CONN)
#   xmrig_compact.pcap: XMRig login and submit as compact JSON (no spaces), as rapidjson Writer emits
# Inert: fixed text bodies, placeholder wallet, no mining.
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

def session(w, C, S, sp, dp, req, resp):
    cs, ss = 1000, 5000
    w(pkt(C, S, sp, dp, cs, 0, 0x02)); w(pkt(S, C, dp, sp, ss, cs + 1, 0x12)); w(pkt(C, S, sp, dp, cs + 1, ss + 1, 0x10))
    w(pkt(C, S, sp, dp, cs + 1, ss + 1, 0x18, req))
    w(pkt(S, C, dp, sp, ss + 1, cs + 1 + len(req), 0x18, resp))
    w(pkt(C, S, sp, dp, cs + 1 + len(req), ss + 1 + len(resp), 0x11)); w(pkt(S, C, dp, sp, ss + 1 + len(resp), cs + 2 + len(req), 0x11))
    w(pkt(C, S, sp, dp, cs + 2 + len(req), ss + 2 + len(resp), 0x10))
def writer(path):
    f = open(path, 'wb'); f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)); t = [1796541000.0]
    def w(p):
        t[0] += 0.01; sec = int(t[0]); us = int((t[0] - sec) * 1e6)
        f.write(struct.pack('<IIII', sec, us, len(p), len(p))); f.write(p)
    return f, w
C, S = '198.51.100.166', '198.51.100.165'
f, w = writer(sys.argv[1] + '/msf_uri_edge.pcap')
for meth, uri in [('GET', uri_with_sum(92, 5)), ('POST', uri_with_sum(98, 27) + '/')]:
    req = ('%s %s HTTP/1.1\r\nHost: 198.51.100.165\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; Trident/7.0; rv:11.0) like Gecko\r\nContent-Length: 0\r\n\r\n' % (meth, uri)).encode()
    session(w, C, S, 50200 + len(uri), 80, req, b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nINERT')
    print(meth, uri, len(uri.strip('/')), sum(uri.strip('/').encode()) % 256)
f.close()
f, w = writer(sys.argv[1] + '/xmrig_compact.pcap')
login = b'{"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"LAB-PLACEHOLDER-WALLET","pass":"x","agent":"XMRig/6.21.0 (Linux x86_64) libuv/1.44.2 gcc/11.2.0","algo":["rx/0"]}}\n'
submit = b'{"id":2,"jsonrpc":"2.0","method":"submit","params":{"id":"lab-sess-1","job_id":"lab-job-1","nonce":"11223302","result":"abababababababababababababababababababababababababababababababab"}}\n'
session(w, C, S, 50301, 3333, login, b'{"id":1,"jsonrpc":"2.0","error":null,"result":{"id":"lab-sess-1","status":"OK"}}\n')
session(w, C, S, 50302, 3333, submit, b'{"id":2,"jsonrpc":"2.0","error":null,"result":{"status":"OK"}}\n')
f.close()
print('ok')
