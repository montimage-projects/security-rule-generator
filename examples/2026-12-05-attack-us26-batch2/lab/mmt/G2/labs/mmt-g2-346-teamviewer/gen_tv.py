"""Crafted (synthetic) TeamViewer traces for rules 346-348. No runnable TeamViewer exists for the lab (proprietary,
GUI, needs TeamViewer's servers), so the packets carry only the byte values public sources document:
- TCP: payload starts 0x17 0x24 (nDPI teamviewer.c), later messages 0x11 0x30 (nDPI), keep-alive 17 24 1B 00 00 both
  ways on TCP 5938 (ET Open sids 2008794/2008795); HTTP fallback User-Agent "Mozilla/4.0 (compatible; MSIE 6.0; DynGate)"
  (ET Open sid 2009475).
- UDP: payload[11..12] = 0x17 0x24, byte 0 a counter starting at 0 (nDPI teamviewer.c), on UDP 5938 and on a dynamic
  peer-to-peer port.
- DNS: lookups of master*.teamviewer.com and router*.teamviewer.com (TeamViewer KB "Ports and URLs used by TeamViewer").
Bytes after the documented ones are filler (0x00 or a deterministic pseudo-random pattern): their meaning is unknown.
Usage (cyberlab craft): python3 gen_tv.py tv-tcp|tv-udp|benign   -> writes $OUT
"""
import os, struct, sys, random
sys.path.insert(0, "/cyberlab")
import craft_pcap as cp

random.seed(5938)
CL = bytes([198, 51, 100, 23]); TV = bytes([203, 0, 113, 59]); PEER = bytes([203, 0, 113, 77]); DNS = bytes([198, 51, 100, 2])
WEB = bytes([203, 0, 113, 80]); TV2 = bytes([203, 0, 113, 60])
MAC_C = bytes.fromhex("020000000017"); MAC_G = bytes.fromhex("0200000000fe")
pkts = []; T = [1764900000.0]; ident = [1]

def emit(src, dst, proto, body, dt=0.01):
    ident[0] += 1
    a, b = (MAC_C, MAC_G) if src == CL else (MAC_G, MAC_C)
    pkts.append((T[0], cp.ethernet(a, b, 0x0800, cp.ipv4(src, dst, proto, body, ident[0]))))
    T[0] += dt

def udp(src, dst, sp, dp, data, dt=0.01): emit(src, dst, 17, cp.udp(src, dst, sp, dp, data), dt)

def tcp_session(srv, sport, dport, msgs):
    s = {"c": 100000 + sport, "s": 900000 + sport}
    def seg(side, flags, data=b""):
        a, b = (CL, srv) if side == "c" else (srv, CL)
        pa, pb = (sport, dport) if side == "c" else (dport, sport)
        o = "s" if side == "c" else "c"
        ack = s[o] if flags & 0x10 else 0
        emit(a, b, 6, cp.tcp(a, b, pa, pb, s[side], ack, flags, data), 0.02)
        s[side] += len(data) + (1 if flags & 0x03 else 0)
    seg("c", 0x02); seg("s", 0x12); seg("c", 0x10)
    for side, data in msgs:
        seg(side, 0x18, data); seg("s" if side == "c" else "c", 0x10)
    seg("c", 0x11); seg("s", 0x11); seg("c", 0x10)

def filler(n): return bytes(random.getrandbits(8) for _ in range(n))

def dnsq(name, qid, qtype=1):
    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0"
    query = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)
    udp(CL, DNS, 50000 + qid % 1000, 53, query)
    ans = struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0) + q + struct.pack("!HH", qtype, 1) + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + TV
    udp(DNS, CL, 53, 50000 + qid % 1000, ans)

def tv_tcp_msgs(n):
    m = [("c", b"\x17\x24" + bytes([0x10, 0x04]) + filler(28)), ("s", b"\x17\x24" + bytes([0x11, 0x04]) + filler(40))]
    for i in range(n):
        m.append(("c", b"\x11\x30" + filler(30 + i)))
        m.append(("s", b"\x11\x30" + filler(60 + i)))
    m += [("c", b"\x17\x24\x1b\x00\x00"), ("s", b"\x17\x24\x1b\x00\x00")]
    return m

def tv_udp(dst, sp, dp, n):
    for i in range(n):
        udp(CL, dst, sp, dp, bytes([i & 0xff]) + filler(10) + b"\x17\x24" + filler(25), 0.2)
        udp(dst, CL, dp, sp, bytes([i & 0xff]) + filler(10) + b"\x17\x24" + filler(25), 0.2)

mode = sys.argv[1]
if mode == "tv-tcp":
    dnsq("master7.teamviewer.com", 4101); dnsq("router12.teamviewer.com", 4102)
    tcp_session(TV, 49731, 5938, tv_tcp_msgs(3))                     # primary port 5938
    tcp_session(TV2, 49733, 443, tv_tcp_msgs(3))                     # fallback: same framing on 443, another router
    tcp_session(WEB, 49735, 80, [("c", b"GET /din.aspx?s=00000000&id=0&client=DynGate&p=10000001 HTTP/1.1\r\nUser-Agent: Mozilla/4.0 (compatible; MSIE 6.0; DynGate)\r\nHost: master7.teamviewer.com\r\n\r\n"), ("s", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")])
elif mode == "tv-udp":
    dnsq("master3.teamviewer.com", 4201); dnsq("router7.teamviewer.com", 4202)
    tv_udp(TV, 53012, 5938, 6)                                       # UDP 5938 to the router
    tv_udp(PEER, 61544, 40122, 6)                                    # peer-to-peer on dynamic ports
elif mode == "benign":
    dnsq("www.teamviewer.com", 4301); dnsq("www.example.com", 4302); dnsq("updates.example.net", 4303)
    tcp_session(WEB, 49801, 443, [("c", b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + filler(200)), ("s", b"\x16\x03\x03\x00\x7a\x02" + filler(120)), ("c", b"\x17\x03\x03\x00\x40" + filler(64)), ("s", b"\x17\x03\x03\x01\x00" + filler(256))])
    tcp_session(WEB, 49803, 80, [("c", b"GET / HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n\r\n"), ("s", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")])
    for i in range(300):                                             # an RTP-like UDP stream with random payloads
        udp(CL, PEER, 16384, 16386, b"\x80\x00" + struct.pack("!HI", i, i * 160) + b"\x12\x34\x56\x78" + filler(160), 0.02)
else:
    sys.exit(2)
pkts.sort(key=lambda p: p[0])
with open(os.environ["OUT"], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for ts, fr in pkts:
        sec = int(ts); usec = int(round((ts - sec) * 1e6))
        f.write(struct.pack("<IIII", sec, usec, len(fr), len(fr)) + fr)
