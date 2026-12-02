#!/usr/bin/env python3
"""Crafted (synthetic) lab traces for the Kitsune Snort rules (issue #89).

Written from public tool sources only (nmap osscan2.cc, SFuzz basic.http,
Saddam.py, hping3 defaults, THC-SSL-DOS, Mirai scanner.c/table.c). No Kitsune
data was read. Every pcap is written full-size (<name>.full.pcap) and then cut
to a 200-byte snap length by editcap (<name>.pcap), like the Kitsune captures.

Usage: python3 gen_traces.py OUTDIR
"""
import os, random, subprocess, sys
from scapy.all import Ether, IP, TCP, UDP, ICMP, Raw, wrpcap

random.seed(89)
OUT = sys.argv[1] if len(sys.argv) > 1 else "out"
os.makedirs(OUT, exist_ok=True)

ATT = "192.168.2.66"; DVR = "192.168.2.10"
CAMS = ["192.168.2.%d" % i for i in range(101, 109)]
CAM = CAMS[0]
MAC = {}
def mac(ip):
    if ip not in MAC:
        MAC[ip] = "02:00:00:%02x:%02x:%02x" % tuple(random.randrange(256) for _ in range(3))
    return MAC[ip]

class Clock:
    def __init__(self, t=1700000000.0): self.t = t
    def tick(self, dt=0.001): self.t += dt; return self.t

def frame(src, dst, l4, t):
    p = Ether(src=mac(src), dst=mac(dst)) / IP(src=src, dst=dst, ttl=64) / l4
    p.time = t
    return p

class Tcp:
    """One TCP connection with consistent sequence numbers."""
    def __init__(self, pkts, clk, cli, srv, sport, dport, win=29200):
        self.p, self.c, self.cli, self.srv, self.sp, self.dp = pkts, clk, cli, srv, sport, dport
        self.cs, self.ss, self.win = random.randrange(1 << 31), random.randrange(1 << 31), win
    def open(self):
        o = [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1, 0)), ("NOP", None), ("WScale", 7)]
        self.p.append(frame(self.cli, self.srv, TCP(sport=self.sp, dport=self.dp, flags="S", seq=self.cs, window=self.win, options=o), self.c.tick()))
        self.p.append(frame(self.srv, self.cli, TCP(sport=self.dp, dport=self.sp, flags="SA", seq=self.ss, ack=self.cs + 1, window=28960, options=o), self.c.tick()))
        self.cs += 1; self.ss += 1
        self.p.append(frame(self.cli, self.srv, TCP(sport=self.sp, dport=self.dp, flags="A", seq=self.cs, ack=self.ss, window=229), self.c.tick()))
        return self
    def c2s(self, data, mss=1448):
        for i in range(0, len(data), mss):
            seg = data[i:i + mss]
            self.p.append(frame(self.cli, self.srv, TCP(sport=self.sp, dport=self.dp, flags="PA", seq=self.cs, ack=self.ss, window=229) / Raw(seg), self.c.tick()))
            self.cs += len(seg)
        self.p.append(frame(self.srv, self.cli, TCP(sport=self.dp, dport=self.sp, flags="A", seq=self.ss, ack=self.cs, window=227), self.c.tick()))
        return self
    def s2c(self, data, mss=1448):
        for i in range(0, len(data), mss):
            seg = data[i:i + mss]
            self.p.append(frame(self.srv, self.cli, TCP(sport=self.dp, dport=self.sp, flags="PA", seq=self.ss, ack=self.cs, window=227) / Raw(seg), self.c.tick()))
            self.ss += len(seg)
        self.p.append(frame(self.cli, self.srv, TCP(sport=self.sp, dport=self.dp, flags="A", seq=self.cs, ack=self.ss, window=229), self.c.tick()))
        return self
    def close(self):
        self.p.append(frame(self.cli, self.srv, TCP(sport=self.sp, dport=self.dp, flags="FA", seq=self.cs, ack=self.ss, window=229), self.c.tick()))
        self.p.append(frame(self.srv, self.cli, TCP(sport=self.dp, dport=self.sp, flags="FA", seq=self.ss, ack=self.cs + 1, window=227), self.c.tick()))
        self.p.append(frame(self.cli, self.srv, TCP(sport=self.sp, dport=self.dp, flags="A", seq=self.cs + 1, ack=self.ss + 1, window=229), self.c.tick()))

def save(name, pkts):
    pkts.sort(key=lambda p: p.time)
    full = os.path.join(OUT, name + ".full.pcap"); cut = os.path.join(OUT, name + ".pcap")
    wrpcap(full, pkts)
    subprocess.run(["editcap", "-F", "pcap", "-s", "200", full, cut], check=True)
    import hashlib, json
    sha = hashlib.sha256(open(cut, "rb").read()).hexdigest()
    json.dump({"trace": os.path.basename(cut), "sha256": sha, "origin": "crafted (synthetic)",
               "generator": "gen_traces.py " + name, "snaplen": 200,
               "note": "scapy-crafted from public tool sources; timing, rate and framing are approximations (UNTESTED against real tool output)"},
              open(cut[:-5] + ".provenance.json", "w"), indent=1)
    print(name, len(pkts), "packets")

def http_page(path):
    body = b"<html><body>" + b"x" * 600 + b"</body></html>"
    return b"HTTP/1.1 200 OK\r\nServer: thttpd\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(body) + body

def benign_web(pkts, clk, n=30, client=DVR, cam=CAM):
    paths = ["/", "/index.html", "/cgi-bin/snapshot.cgi?chn=0", "/cgi-bin/hi3510/param.cgi?cmd=getserverinfo",
             "/cgi-bin/param.cgi?action=list&group=Network%20Settings", "/images/logo%2Dsmall.png", "/favicon.ico"]
    for i in range(n):
        path = paths[i % len(paths)]
        s = Tcp(pkts, clk, client, cam, 40000 + i, 80).open()
        s.c2s(b"GET " + path.encode() + b" HTTP/1.1\r\nHost: " + cam.encode() + b"\r\nUser-Agent: Mozilla/5.0\r\nAuthorization: Basic YWRtaW46YWRtaW4=\r\n\r\n")
        s.s2c(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n" if path == "/favicon.ico" else http_page(path))
        s.close(); clk.tick(0.33)

# ---------------------------------------------------------------- OS scan (nmap -O)
def os_scan():
    a, c = [], Clock()
    # 1) nmap -O starts with a SYN port scan (default -sS of the top ports)
    for i, port in enumerate(random.sample(range(1, 10000), 200) + [80, 554]):
        a.append(frame(ATT, CAM, TCP(sport=51234, dport=port, flags="S", seq=random.randrange(1 << 32), window=1024, options=[("MSS", 1460)]), c.tick(0.002)))
        rep = TCP(sport=port, dport=51234, flags="SA" if port in (80, 554) else "RA", window=28960 if port in (80, 554) else 0)
        a.append(frame(CAM, ATT, rep, c.tick(0.0005)))
    # 2) SEQ probes (osscan2.cc prbWindowSz / prbOpts) to the open port
    for w in (1, 63, 4, 4, 16, 512):
        a.append(frame(ATT, CAM, TCP(sport=random.randrange(40000, 60000), dport=80, flags="S", window=w,
                       options=[("WScale", 10), ("NOP", None), ("MSS", 1460), ("Timestamp", (0xFFFFFFFF, 0)), ("SAckOK", b"")]), c.tick(0.1)))
    # 3) IE probes: ICMP echo code 9 (120 zero bytes) and code 0 tos 4 (150 zero bytes)
    a.append(frame(ATT, CAM, ICMP(type=8, code=9, id=random.randrange(65536), seq=295) / Raw(b"\x00" * 120), c.tick(0.1)))
    a.append(frame(ATT, CAM, ICMP(type=8, code=0, id=random.randrange(65536), seq=296) / Raw(b"\x00" * 150), c.tick(0.1)))
    # 4) ECN probe: SYN+ECE+CWR, window 3, urgent pointer 0xF7F5
    a.append(frame(ATT, CAM, TCP(sport=random.randrange(40000, 60000), dport=80, flags="SEC", window=3, urgptr=0xF7F5,
                   options=[("WScale", 10), ("NOP", None), ("MSS", 1460), ("SAckOK", b""), ("NOP", None), ("NOP", None)]), c.tick(0.1)))
    # 5) T2-T7
    t = [(80, "", 128), (80, "SFUP", 256), (80, "A", 1024), (1, "S", 31337), (1, "A", 32768), (1, "FPU", 65535)]
    for port, fl, w in t:
        a.append(frame(ATT, CAM, TCP(sport=random.randrange(40000, 60000), dport=port, flags=fl, window=w,
                       options=[("WScale", 10), ("NOP", None), ("MSS", 265), ("Timestamp", (0xFFFFFFFF, 0)), ("SAckOK", b"")]), c.tick(0.1)))
    # 6) U1: UDP to a closed port, 300 x 'C'
    a.append(frame(ATT, CAM, UDP(sport=random.randrange(40000, 60000), dport=31337) / Raw(b"C" * 300), c.tick(0.1)))
    save("os_scan.attack", a)
    b, c = [], Clock()
    benign_web(b, c, n=20)
    # an ECN-capable client (RFC 3168 ECN-setup SYN: SYN+ECE+CWR with a normal window)
    s = Tcp(b, c, DVR, CAM, 45000, 80, win=64240)
    b.append(frame(DVR, CAM, TCP(sport=45001, dport=80, flags="SEC", window=64240, options=[("MSS", 1460), ("SAckOK", b"")]), c.tick()))
    b.append(frame(CAM, DVR, TCP(sport=80, dport=45001, flags="SAE", window=28960), c.tick()))
    for i in range(5):   # ordinary ping
        b.append(frame(DVR, CAM, ICMP(type=8, code=0, id=7, seq=i) / Raw(b"\x00" * 56), c.tick(1)))
        b.append(frame(CAM, DVR, ICMP(type=0, code=0, id=7, seq=i) / Raw(b"\x00" * 56), c.tick(0.001)))
    save("os_scan.benign", b)

# ---------------------------------------------------------------- Fuzzing (SFuzz basic.http)
def fuzzing():
    a, c = [], Clock()
    tokens = [b"%n" * 40, b"%f" * 40, b"%%n" * 30, b"A" * 10024, b"\x99" * 2000, b"\xcb" * 2000,
              b"%#123456x", b"%s%s%s%s%s", b"%p%p%p%p%p", b"%x%x%x%x%x", b"%.1024d", b"%99999999999s",
              b"AREALLYBADSTRING", b"%#0123456x%08x%x%s%p%d%n%o%u%c%h%l%q%j%z%Z%t%i%e%g%f%a%C%S%08x%%",
              b"../../../etc/passwd", b"./../../etc/", b"\x99", b"\xcd", b"%20s", b"%08x", b"%99999999999s"]   # literal= tokens (short)
    templates = [b"GET /FUZZ HTTP/1.0\r\n\r\n", b"GET / FUZZ/1.0\r\n\r\n", b"GET / HTTP/FUZZ.0\r\n\r\n",
                 b"GET FUZZ HTTP/1.0\r\n\r\n", b"HEAD /FUZZ HTTP/1.0\r\n\r\n", b"POST /FUZZ HTTP/1.0\r\n\r\n",
                 b"GET / HTTP/1.1\r\nHost: FUZZ\r\n\r\n", b"GET /FUZZ HTTP/1.1\r\nHost: hostname\r\n\r\n"]
    i = 0
    for tok in tokens:
        for tpl in templates[:4]:
            s = Tcp(a, c, ATT, CAM, 30000 + i, 80).open(); i += 1
            s.c2s(tpl.replace(b"FUZZ", tok))
            s.s2c(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n" if b"HTTP/" not in tpl.replace(b"FUZZ", b"") or tpl.startswith(b"GET / ")
                  else b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            s.close(); c.tick(0.2)   # reqwait=200 ms
    save("fuzzing.attack", a)
    b, c = [], Clock()
    benign_web(b, c, n=40)
    save("fuzzing.benign", b)

# ---------------------------------------------------------------- SSDP flood (Saddam)
MSEARCH = (b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n'
           b'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n')
def ssdp_resp(cam, k):
    return (b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: http://%s:49152/rootDesc.xml\r\n"
            b"SERVER: Linux/3.0 UPnP/1.0 IpCam/1.0\r\nST: upnp:rootdevice\r\nUSN: uuid:cafe%04d-0000-0000-0000-000000000000::upnp:rootdevice\r\n\r\n"
            % (cam.encode(), k))
def ssdp():
    a, c = [], Clock()
    for n in range(1500):          # ~1.5 s of spoofed M-SEARCH (src = victim DVR) to every camera
        cam = CAMS[n % len(CAMS)]; sp = random.randrange(1, 65536)
        a.append(frame(DVR, cam, UDP(sport=sp, dport=1900) / Raw(MSEARCH), c.tick(0.001)))
        a.append(frame(cam, DVR, UDP(sport=1900, dport=sp) / Raw(ssdp_resp(cam, n % 8)), c.tick(0.0001)))
    save("ssdp_flood.attack", a)
    b, c = [], Clock()
    for rnd in range(4):           # a control point searches every 30 s; each camera answers 3 times
        sp = 50000 + rnd
        for _ in range(3):
            b.append(frame(DVR, "239.255.255.250", UDP(sport=sp, dport=1900) / Raw(MSEARCH), c.tick(0.1)))
        for cam in CAMS:
            for k in range(3):
                b.append(frame(cam, DVR, UDP(sport=1900, dport=sp) / Raw(ssdp_resp(cam, k)), c.tick(0.05)))
        for cam in CAMS:           # periodic NOTIFY alive to the multicast group
            b.append(frame(cam, "239.255.255.250", UDP(sport=1900, dport=1900) / Raw(
                b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\n\r\n"), c.tick(0.1)))
        c.tick(30)
    save("ssdp_flood.benign", b)

# ---------------------------------------------------------------- SYN DoS (hping3 -S -p 80 --flood)
def syn_dos():
    a, c = [], Clock()
    sp = random.randrange(1024, 65000)
    for n in range(2000):          # hping3: window 512 (DEFAULT_SRCWINSIZE), source port incremented per packet, no options
        a.append(frame(ATT, CAM, TCP(sport=(sp + n) % 65536, dport=80, flags="S", seq=random.randrange(1 << 32), window=512), c.tick(0.0005)))
    save("syn_dos.attack", a)
    b, c = [], Clock()
    benign_web(b, c, n=40)
    for i in range(6):             # a browser opening 6 parallel connections at once
        Tcp(b, c, DVR, CAM, 41000 + i, 80).open().close()
    save("syn_dos.benign", b)

# ---------------------------------------------------------------- SSL renegotiation (THC-SSL-DOS, TLSv1)
def rec(ct, body): return bytes([ct, 3, 1]) + len(body).to_bytes(2, "big") + body
def hs(t, body): return bytes([t]) + len(body).to_bytes(3, "big") + body
def client_hello():
    body = b"\x03\x01" + os.urandom(32) + b"\x00" + b"\x00\x08\x00\x2f\x00\x35\x00\x0a\x00\xff" + b"\x01\x00"
    return rec(22, hs(1, body))
def server_flight():
    sh = hs(2, b"\x03\x01" + os.urandom(32) + b"\x00\x00\x2f\x00")
    cert = hs(11, b"\x00\x03\x00" + os.urandom(700))
    return rec(22, sh + cert + hs(14, b""))
def tls_session(pkts, clk, cli, srv, sport, renegs=0, appdata=3):
    s = Tcp(pkts, clk, cli, srv, sport, 443).open()
    s.c2s(client_hello()); s.s2c(server_flight())
    s.c2s(rec(22, hs(16, b"\x01\x00" + os.urandom(256))) + rec(20, b"\x01") + rec(22, os.urandom(48)))   # CKE + CCS + Finished
    s.s2c(rec(20, b"\x01") + rec(22, os.urandom(48)))
    for _ in range(renegs):        # renegotiation inside the encrypted channel: every handshake record is ciphertext
        s.c2s(rec(22, os.urandom(112)))                                   # encrypted ClientHello
        s.s2c(rec(22, os.urandom(800)))                                   # encrypted ServerHello..Done
        s.c2s(rec(22, os.urandom(304)) + rec(20, os.urandom(32)) + rec(22, os.urandom(48)))
        s.s2c(rec(20, os.urandom(32)) + rec(22, os.urandom(48)))
        clk.tick(0.01)
    for _ in range(appdata):
        s.c2s(rec(23, os.urandom(400))); s.s2c(rec(23, os.urandom(1200)))
    s.close()
def ssl_reneg():
    a, c = [], Clock()
    for k in range(4):
        tls_session(a, c, ATT, CAM, 33000 + k, renegs=60, appdata=0)
    save("ssl_reneg.attack", a)
    b, c = [], Clock()
    for k in range(20):            # 20 ordinary HTTPS sessions in 20 s from one client
        tls_session(b, c, DVR, CAM, 43000 + k, renegs=0, appdata=3); c.tick(1)
    save("ssl_reneg.benign", b)

# ---------------------------------------------------------------- Mirai telnet brute force + scan
CREDS = [(b"root", b"xc3511"), (b"root", b"vizxv"), (b"root", b"admin"), (b"admin", b"admin"), (b"root", b"888888"),
         (b"root", b"xmhdipc"), (b"root", b"default"), (b"support", b"support"), (b"user", b"user"), (b"guest", b"12345")]
IOT = ["192.168.3.%d" % i for i in range(20, 32)]
BOT = "192.168.3.21"
NEG = b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27"
def telnet_attempt(pkts, clk, cli, srv, sport, user, pw, success=False, dport=23):
    s = Tcp(pkts, clk, cli, srv, sport, dport).open()
    s.s2c(NEG); s.c2s(b"\xff\xfc\x18\xff\xfc\x20\xff\xfc\x23\xff\xfc\x27")  # Mirai answers every DO with WONT
    s.s2c(b"\r\nlogin: ")
    s.c2s(user); s.c2s(b"\r\n")                                            # two send() calls (scanner.c 463-464)
    s.s2c(b"Password: ")
    s.c2s(pw); s.c2s(b"\r\n")
    if success:
        s.s2c(b"\r\n# ")
        for cmd in (b"enable", b"system", b"shell", b"sh", b"/bin/busybox MIRAI"):
            s.c2s(cmd); s.c2s(b"\r\n")
        s.s2c(b"MIRAI: applet not found\r\n# ")
    else:
        s.s2c(b"\r\nLogin incorrect\r\n")
    s.close()
def mirai():
    a, c = [], Clock()
    victim = IOT[5]
    for i, (u, p) in enumerate(CREDS):
        telnet_attempt(a, c, BOT, victim, 35000 + i, u, p, success=(i == len(CREDS) - 1)); c.tick(1.5)
    save("mirai_bruteforce.attack", a)
    b, c = [], Clock()
    # a person logging in by hand (character mode: one key per segment, Enter = CR NUL)
    s = Tcp(b, c, "192.168.3.100", IOT[5], 44000, 23).open()
    s.s2c(NEG); s.c2s(b"\xff\xfb\x18\xff\xfb\x20"); s.s2c(b"\r\nlogin: ")
    for ch in [b"r", b"o", b"o", b"t", b"\r\x00"]: s.c2s(ch); c.tick(0.2)
    s.s2c(b"Password: ")
    for ch in [b"s", b"3", b"c", b"r", b"3", b"t", b"\r\x00"]: s.c2s(ch); c.tick(0.2)
    s.s2c(b"\r\n# ")
    for ch in b"/bin/busybox ls\r\x00": s.c2s(bytes([ch]))
    s.s2c(b"bin dev etc\r\n# "); s.close()
    # a line-mode client that types the password wrong once, then right (2 attempts, 2 connections)
    telnet_attempt(b, c, "192.168.3.100", IOT[6], 44001, b"admin", b"wrongpw"); c.tick(20)
    telnet_attempt(b, c, "192.168.3.100", IOT[6], 44002, b"admin", b"Ok-pass-1")
    save("mirai_bruteforce.benign", b)
    # scanning: raw SYNs (doff 5, random window, seq = destination address) to 23 (9/10) and 2323 (1/10)
    a, c = [], Clock()
    for n in range(400):
        dst = "%d.%d.%d.%d" % (random.choice([192, 10, 172, 81, 104]), random.randrange(256), random.randrange(256), random.randrange(1, 255))
        dport = 2323 if n % 10 == 0 else 23
        seq = int.from_bytes(bytes(int(x) for x in dst.split(".")), "big")
        a.append(frame(BOT, dst, TCP(sport=random.randrange(1024, 65535), dport=dport, flags="S", seq=seq, window=random.randrange(65536)), c.tick(0.005)))
    save("mirai_scan.attack", a)
    b, c = [], Clock()
    for i, dev in enumerate(IOT):  # IoT devices talking to their cloud over HTTPS/HTTP, plus one admin telnet session
        for k in range(5):
            Tcp(b, c, dev, "52.1.2.%d" % (i + 1), 46000 + i * 10 + k, 443 if k % 2 else 80).open().close(); c.tick(0.5)
    Tcp(b, c, "192.168.3.100", IOT[0], 47000, 23).open().close()
    save("mirai_scan.benign", b)

if __name__ == "__main__":
    os_scan(); fuzzing(); ssdp(); syn_dos(); ssl_reneg(); mirai()
