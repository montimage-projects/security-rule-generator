#!/usr/bin/env python3
"""Crafted (synthetic) pcaps for the Kitsune MMT rules. Written from tool sources and RFCs only.
No Kitsune data was opened. Every trace is labelled crafted: timing comes from the tool sources
cited per function, not from a real run.

Usage: python3 gen_crafted.py <outdir>
Writes <outdir>/<id>.<name>.{attack,benign}.pcap ; then run editcap -s 200 to get the
Kitsune-compatible (200-byte snaplen) copies.
"""
import os, random, sys, struct
from scapy.all import Ether, ARP, IP, TCP, UDP, Raw, wrpcap

random.seed(89)
OUT = sys.argv[1] if len(sys.argv) > 1 else "."
os.makedirs(OUT, exist_ok=True)
T0 = 1764680000.0  # fixed epoch so traces are reproducible

def mac(n): return "02:00:00:00:%02x:%02x" % (n >> 8 & 0xff, n & 0xff)
# surveillance LAN (paper: IP cameras + DVR, attacker on the LAN); all RFC1918
DVR, CAM1, CAM2, CAM3, CAM4, ATK = "192.168.2.2", "192.168.2.11", "192.168.2.12", "192.168.2.13", "192.168.2.14", "192.168.2.66"
GW = "192.168.2.1"
M = {DVR: mac(2), CAM1: mac(11), CAM2: mac(12), CAM3: mac(13), CAM4: mac(14), ATK: mac(66), GW: mac(1)}

class Flow:
    """A TCP connection with a real handshake; returns packets with timestamps."""
    def __init__(self, c, s, sport, dport, t, cmac=None, smac=None, syn_opts=True):
        self.c, self.s, self.sp, self.dp, self.t = c, s, sport, dport, t
        self.ce = Ether(src=cmac or M.get(c, mac(200)), dst=smac or M.get(s, mac(201)))
        self.se = Ether(src=smac or M.get(s, mac(201)), dst=cmac or M.get(c, mac(200)))
        self.cs, self.ss = random.randrange(1 << 31), random.randrange(1 << 31)
        self.pkts = []
        opts = [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1, 0)), ("NOP", None), ("WScale", 7)] if syn_opts else []
        self._add(self.ce / IP(src=c, dst=s) / TCP(sport=sport, dport=dport, flags="S", seq=self.cs, window=64240, options=opts), 0.0005)
        self._add(self.se / IP(src=s, dst=c) / TCP(sport=dport, dport=sport, flags="SA", seq=self.ss, ack=self.cs + 1, window=65160, options=[("MSS", 1460)]), 0.0005)
        self.cs += 1; self.ss += 1
        self._add(self.ce / IP(src=c, dst=s) / TCP(sport=sport, dport=dport, flags="A", seq=self.cs, ack=self.ss, window=502), 0.001)
    def _add(self, p, dt):
        p.time = self.t; self.t += dt; self.pkts.append(p)
    def cdata(self, data, dt=0.001, mss=1448):
        for i in range(0, len(data), mss):
            seg = data[i:i + mss]
            self._add(self.ce / IP(src=self.c, dst=self.s) / TCP(sport=self.sp, dport=self.dp, flags="PA", seq=self.cs, ack=self.ss, window=502) / Raw(seg), dt)
            self.cs += len(seg)
        self._add(self.se / IP(src=self.s, dst=self.c) / TCP(sport=self.dp, dport=self.sp, flags="A", seq=self.ss, ack=self.cs, window=509), dt)
    def sdata(self, data, dt=0.001):
        self._add(self.se / IP(src=self.s, dst=self.c) / TCP(sport=self.dp, dport=self.sp, flags="PA", seq=self.ss, ack=self.cs, window=509) / Raw(data), dt)
        self.ss += len(data)
        self._add(self.ce / IP(src=self.c, dst=self.s) / TCP(sport=self.sp, dport=self.dp, flags="A", seq=self.cs, ack=self.ss, window=502), dt)
    def close(self, dt=0.001):
        self._add(self.ce / IP(src=self.c, dst=self.s) / TCP(sport=self.sp, dport=self.dp, flags="FA", seq=self.cs, ack=self.ss), dt)
        self._add(self.se / IP(src=self.s, dst=self.c) / TCP(sport=self.dp, dport=self.sp, flags="FA", seq=self.ss, ack=self.cs + 1), dt)
        self._add(self.ce / IP(src=self.c, dst=self.s) / TCP(sport=self.sp, dport=self.dp, flags="A", seq=self.cs + 1, ack=self.ss + 1), dt)
        return self.pkts

def save(name, pkts):
    pkts.sort(key=lambda p: p.time)
    wrpcap(os.path.join(OUT, name), pkts)
    print(name, len(pkts))

HTTP_OK = b"HTTP/1.1 200 OK\r\nServer: Hipcam\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"
HTTP_400 = b"HTTP/1.1 400 Bad Request\r\nServer: Hipcam\r\nContent-Length: 0\r\n\r\n"

# ---------------------------------------------------------------- 255 fuzzing (SFuzz)
# sfuzz-sample/basic.http + basic-fuzz-strings.list (https://github.com/orgcandman/Simple-Fuzzer):
# FUZZ is replaced by sequences expanded up to maxseqlen (A..., %n..., %s..., 0x99...) and literals
# (AREALLYBADSTRING, ./../../../etc/), in the URI, the method and the HTTP version; reqwait=200 ms.
def fuzz():
    seqs = [b"A" * 1200, b"%n" * 300, b"%s%p%x%d" * 80, b"\x99" * 600, b"%x%x%x%x%x" * 60, b"%.1024d", b"%#123456x" * 4]
    lits = [b"./../../../etc/", b"AREALLYBADSTRING", b"oaiwrlkjgaoiul;234987 103984a;lk-814 1"]
    cgis = [b"/cgi-bin/hi3510/param.cgi?cmd=", b"/cgi-bin/snapshot.cgi?chn=", b"/web/cgi-bin/hi3510/ptzctrl.cgi?-step="]
    tmpl = []
    for f in seqs + lits:
        for c in cgis:
            tmpl.append(b"GET " + c + f + b" HTTP/1.1\r\nHost: 192.168.2.11\r\n\r\n")
        tmpl.append(b"GET / HTTP/" + f + b".0\r\n\r\n")
        tmpl.append(b"POST /cgi-bin/" + f + b" HTTP/1.0\r\n\r\n")
    pk, t, sp = [], T0, 41000
    for req in tmpl:
        fl = Flow(ATK, CAM1, sp, 80, t); fl.cdata(req); fl.sdata(HTTP_400); pk += fl.close()
        t += 0.2; sp += 1
    save("255.http_cgi_fuzzing.attack.pcap", pk)
    ben = [b"GET /cgi-bin/hi3510/param.cgi?cmd=getserverinfo HTTP/1.1\r\nHost: 192.168.2.11\r\nAuthorization: Basic YWRtaW46YWRtaW4=\r\n\r\n",
           b"GET /cgi-bin/hi3510/param.cgi?cmd=setoverlayattr&-region=0&-name=Front%20Door%2F1 HTTP/1.1\r\nHost: 192.168.2.11\r\n\r\n",
           b"GET /tmpfs/auto.jpg?usr=admin&pwd=admin&t=1764680000 HTTP/1.1\r\nHost: 192.168.2.11\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\n\r\n",
           b"POST /cgi-bin/hi3510/param.cgi HTTP/1.1\r\nHost: 192.168.2.11\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 27\r\n\r\ncmd=getvencattr&-chn=11%2C12",
           b"GET /web/index.html HTTP/1.1\r\nHost: 192.168.2.11\r\nAccept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.5\r\n\r\n",
           b"GET /videostream.cgi?user=admin&pwd=admin&resolution=32&rate=0 HTTP/1.1\r\nHost: 192.168.2.11\r\n\r\n"]
    pk, t, sp = [], T0, 42000
    for i in range(30):
        fl = Flow(DVR, CAM1, sp, 80, t); fl.cdata(ben[i % len(ben)]); fl.sdata(HTTP_OK); pk += fl.close()
        t += 1.0; sp += 1
    # other plaintext command protocols on the same LAN must stay silent: RTSP from the DVR to a camera (554)
    # and an FTP login (21); their lines start with upper-case tokens too
    fl = Flow(DVR, CAM1, 42100, 554, t)
    for i, rq in enumerate([b"OPTIONS rtsp://192.168.2.11:554/11 RTSP/1.0
CSeq: 1
User-Agent: LibVLC/3.0.20

",
                            b"DESCRIBE rtsp://192.168.2.11:554/11 RTSP/1.0
CSeq: 2
Accept: application/sdp

",
                            b"SETUP rtsp://192.168.2.11:554/11/trackID=0 RTSP/1.0
CSeq: 3
Transport: RTP/AVP;unicast;client_port=60000-60001

",
                            b"PLAY rtsp://192.168.2.11:554/11 RTSP/1.0
CSeq: 4
Session: 12345678
Range: npt=0.000-

"]):
        fl.cdata(rq); fl.sdata(b"RTSP/1.0 200 OK
CSeq: %d

" % (i + 1))
    pk += fl.close(); t = fl.t + 1
    fl = Flow(DVR, CAM1, 42101, 21, t)
    fl.sdata(b"220 FTP server ready
")
    for c in [b"USER admin
", b"PASS admin
", b"TYPE I
", b"PASV
", b"RETR record_20261202.264
", b"QUIT
"]:
        fl.cdata(c); fl.sdata(b"200 OK
")
    pk += fl.close()
    save("255.http_cgi_fuzzing.benign.pcap", pk)

# ---------------------------------------------------------------- 256 video injection (VideoJak)
# https://videojak.sourceforge.net/: VideoJak learns the RTP port, sequence numbers and timestamps of the
# live session, rewrites them in a recorded payload and sends it to the target over the learned port.
# The DVR then receives two interleaved packet series on one RTP flow. RTP: RFC 3550 (seq +1 per packet,
# 90 kHz video clock), PT 96 dynamic H.264 (RFC 6184).
def rtp(ssrc, seq, ts, marker=0, pt=96, payload=b""):
    return struct.pack("!BBHII", 0x80, (marker << 7) | pt, seq & 0xffff, ts & 0xffffffff, ssrc) + payload
def nal(n): return bytes([0x7c, 0x85]) + bytes((i * 7 + n) & 0xff for i in range(1100))
def video_stream(src, dst, sport, dport, t, secs, ssrc, seq0, ts0, fps=25, pkts_per_frame=4):
    pk, seq, ts = [], seq0, ts0
    for f in range(int(secs * fps)):
        for k in range(pkts_per_frame):
            p = Ether(src=M[src], dst=M[dst]) / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(rtp(ssrc, seq, ts, int(k == pkts_per_frame - 1), payload=nal(seq)))
            p.time = t + f / fps + k * 0.002; pk.append(p); seq += 1
        ts += 90000 // fps
    return pk
def video():
    live = video_stream(CAM2, DVR, 50000, 60000, T0, 6, 0x1a2b3c4d, 1000, 3600000)
    # injection starts at t=2 s: the attacker (MitM, spoofing CAM2's address and port) sends the recorded
    # clip with seq/ts rewritten a little ahead of the live ones, so both series interleave on one flow
    inj = video_stream(CAM2, DVR, 50000, 60000, T0 + 2.0, 4, 0x1a2b3c4d, 1000 + 200 + 40, 3600000 + 2 * 90000 + 18000)
    for p in inj: p[Ether].src = M[ATK]
    save("256.rtp_video_injection.attack.pcap", live + inj)
    # replay variant: a recorded clip that keeps its own SSRC, on the same flow
    rec = video_stream(CAM2, DVR, 50000, 60000, T0 + 2.0, 4, 0x0badf00d, 31000, 777000)
    for p in rec: p[Ether].src = M[ATK]
    save("256.rtp_video_injection.attack_ssrc.pcap", live + rec)
    # benign: two cameras streaming to the DVR, one with 1 % packet loss and a seq wrap at 65535
    b1 = video_stream(CAM3, DVR, 50002, 60002, T0, 6, 0x11112222, 65300, 1000)
    b1 = [p for i, p in enumerate(b1) if i % 100 != 50]
    b2 = video_stream(CAM4, DVR, 50004, 60004, T0 + 0.01, 6, 0x33334444, 42, 5000)
    save("256.rtp_video_injection.benign.pcap", b1 + b2)

# ---------------------------------------------------------------- 257 ARP MitM (ettercap)
# etter.conf: arp_poison_warm_up = 1 s, arp_poison_delay = 10 s, arp_poison_reply = 1, arp_poison_request = 0.
# ettercap -M arp /CAM1// /DVR// tells CAM1 that the DVR is at the attacker's MAC, and the DVR that CAM1 is.
def arp_pkt(op, sha, sip, tha, tip, edst):
    return Ether(src=sha, dst=edst) / ARP(op=op, hwsrc=sha, psrc=sip, hwdst=tha, pdst=tip)
def arp():
    pk, t = [], T0
    for a, b in ((DVR, CAM1), (CAM1, DVR), (CAM2, DVR)):  # normal resolution before the attack
        q = arp_pkt(1, M[a], a, "00:00:00:00:00:00", b, "ff:ff:ff:ff:ff:ff"); q.time = t; pk.append(q)
        r = arp_pkt(2, M[b], b, M[a], a, M[a]); r.time = t + 0.0003; pk.append(r); t += 0.5
    for i, ip in enumerate([GW, DVR, CAM1, CAM2, CAM3, CAM4]):  # ettercap host scan
        q = arp_pkt(1, M[ATK], ATK, "00:00:00:00:00:00", ip, "ff:ff:ff:ff:ff:ff"); q.time = t + i * 0.01; pk.append(q)
        r = arp_pkt(2, M[ip], ip, M[ATK], ATK, M[ATK]); r.time = t + i * 0.01 + 0.0003; pk.append(r)
    t += 1.0
    for rnd in range(5):  # warm-up round, then every arp_poison_delay = 10 s
        for k in range(2):
            p1 = arp_pkt(2, M[ATK], DVR, M[CAM1], CAM1, M[CAM1]); p1.time = t; pk.append(p1)
            p2 = arp_pkt(2, M[ATK], CAM1, M[DVR], DVR, M[DVR]); p2.time = t + 0.001; pk.append(p2)
            t += 0.01
        t += 1.0 if rnd == 0 else 10.0
    save("257.arp_mitm_poisoning.attack.pcap", pk)
    # benign: ARP requests/replies among all hosts, gratuitous ARP of a rebooting camera, refreshes every 20 s
    pk, t = [], T0
    hosts = [GW, DVR, CAM1, CAM2, CAM3, CAM4]
    for rnd in range(3):
        for a in hosts:
            for b in hosts:
                if a == b: continue
                q = arp_pkt(1, M[a], a, "00:00:00:00:00:00", b, "ff:ff:ff:ff:ff:ff"); q.time = t; pk.append(q)
                r = arp_pkt(2, M[b], b, M[a], a, M[a]); r.time = t + 0.0003; pk.append(r); t += 0.05
        # RFC 5227: a rebooting camera probes its address (sender IP 0.0.0.0), then announces it
        g = arp_pkt(1, M[CAM3], "0.0.0.0", "00:00:00:00:00:00", CAM3, "ff:ff:ff:ff:ff:ff"); g.time = t - 1.0; pk.append(g)
        g = arp_pkt(2, M[CAM3], CAM3, "ff:ff:ff:ff:ff:ff", CAM3, "ff:ff:ff:ff:ff:ff"); g.time = t; pk.append(g)
        g = arp_pkt(1, M[CAM3], CAM3, "00:00:00:00:00:00", CAM3, "ff:ff:ff:ff:ff:ff"); g.time = t + 0.2; pk.append(g)
        t += 20.0
    save("257.arp_mitm_poisoning.benign.pcap", pk)

# ---------------------------------------------------------------- 259 SSDP flood (Saddam)
# Saddam.py (https://github.com/OffensivePython/Saddam): payload M-SEARCH * ... ST: ssdp:all, sent from a
# spoofed source (the victim) to UDP 1900 of each reflector; every reflector answers the victim with unicast
# 200 OK responses (one per ST it serves).
MSEARCH = b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n'
def ssdp_resp(cam, st):
    return ("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: http://%s:49152/rootDesc.xml\r\nSERVER: Linux/3.0.8 UPnP/1.0 IpCam/1.0\r\nST: %s\r\nUSN: uuid:cam-%s::%s\r\n\r\n" % (cam, st, cam[-2:], st)).encode()
def ssdp_notify(cam, nt):
    return ("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://%s:49152/rootDesc.xml\r\nNT: %s\r\nNTS: ssdp:alive\r\nSERVER: Linux/3.0.8 UPnP/1.0 IpCam/1.0\r\nUSN: uuid:cam-%s::%s\r\n\r\n" % (cam, nt, cam[-2:], nt)).encode()
STS = ["upnp:rootdevice", "urn:schemas-upnp-org:device:Basic:1", "urn:schemas-upnp-org:service:ConnectionManager:1"]
def ssdp():
    pk, t = [], T0
    cams = [CAM1, CAM2, CAM3, CAM4]
    for i in range(600):  # 200 spoofed M-SEARCH per second for 3 s, round-robin over the cameras
        cam = cams[i % 4]; sp = 1024 + (i * 37) % 60000
        q = Ether(src=M[ATK], dst=M[cam]) / IP(src=DVR, dst=cam) / UDP(sport=sp, dport=1900) / Raw(MSEARCH); q.time = t; pk.append(q)
        for j, st in enumerate(STS):
            r = Ether(src=M[cam], dst=M[DVR]) / IP(src=cam, dst=DVR) / UDP(sport=1900, dport=sp) / Raw(ssdp_resp(cam, st)); r.time = t + 0.002 + j * 0.0005; pk.append(r)
        t += 0.005
    save("259.ssdp_flood.attack.pcap", pk)
    # benign: each camera multicasts its NOTIFY set twice; the DVR multicasts one M-SEARCH (MX 2) and every
    # camera answers once per ST, spread over the MX window
    pk, t = [], T0
    for cam in cams:
        for rep in range(2):
            for st in STS:
                n = Ether(src=M[cam], dst="01:00:5e:7f:ff:fa") / IP(src=cam, dst="239.255.255.250", ttl=4) / UDP(sport=1900, dport=1900) / Raw(ssdp_notify(cam, st)); n.time = t; pk.append(n); t += 0.01
        t += 0.3
    q = Ether(src=M[DVR], dst="01:00:5e:7f:ff:fa") / IP(src=DVR, dst="239.255.255.250", ttl=4) / UDP(sport=50123, dport=1900) / Raw(MSEARCH); q.time = t; pk.append(q)
    for i, cam in enumerate(cams):
        for j, st in enumerate(STS):
            r = Ether(src=M[cam], dst=M[DVR]) / IP(src=cam, dst=DVR) / UDP(sport=1900, dport=50123) / Raw(ssdp_resp(cam, st)); r.time = t + 0.3 * (i + 1) + j * 0.01; pk.append(r)
    save("259.ssdp_flood.benign.pcap", pk)

# ---------------------------------------------------------------- Mirai (IoT Wi-Fi network)
# Mirai bot/scanner.c (https://github.com/jgamblin/Mirai-Source-Code): raw SYN, doff=5 (no options), random
# IP id and window, dest 23 (2323 for every 10th), tcph->seq = iph->daddr, SCANNER_RAW_PPS = 160 per second.
# Brute force: one credential pair per connection (add_auth_entry table), then "enable", "system", "shell",
# "sh", "/bin/busybox MIRAI" (table.c TABLE_SCAN_* decoded with the 0x22 XOR key).
BOT, DEV1, DEV2, PC1 = "192.168.10.23", "192.168.10.31", "192.168.10.32", "192.168.10.100"
for a, n in ((BOT, 23), (DEV1, 31), (DEV2, 32), (PC1, 100)): M[a] = mac(0x0a00 + n)
WGW = "192.168.10.1"; M[WGW] = mac(0x0a01)
def rand_target(i):
    if i % 5 == 0: return "192.168.10.%d" % (2 + i % 250)  # some land in the local /24
    return "%d.%d.%d.%d" % (random.choice([5, 31, 45, 77, 91, 103, 178, 185, 200]), random.randrange(256), random.randrange(256), random.randrange(1, 255))
def mirai_scan():
    pk = []
    for i in range(480):  # 3 s at 160 pps
        dst = rand_target(i)
        dport = 2323 if i % 10 == 0 else 23
        seq = struct.unpack("!I", bytes(int(x) for x in dst.split(".")))[0]
        emac = M[WGW] if not dst.startswith("192.168.10.") else mac(0x0b00 + int(dst.split(".")[-1]))
        p = Ether(src=M[BOT], dst=emac) / IP(src=BOT, dst=dst, id=random.randrange(65536)) / TCP(sport=random.randrange(1024, 65535), dport=dport, flags="S", seq=seq, window=random.randrange(65536))
        p.time = T0 + (i // 160) + (i % 160) * 0.006; pk.append(p)
    save("263.mirai_telnet_scan.attack.pcap", pk)
    # benign: normal clients opening telnet and web connections (kernel SYNs: options, random ISN)
    pk, t = [], T0
    for i in range(40):
        dst = [DEV1, DEV2, WGW][i % 3]; dport = [23, 2323, 80, 443][i % 4]
        fl = Flow(PC1, dst, 50000 + i, dport, t); pk += fl.close(); t += 0.25
    # hping-like SYNs with small seq and window 512: must not match (seq != dst)
    for i in range(20):
        p = Ether(src=M[PC1], dst=M[DEV1]) / IP(src=PC1, dst=DEV1) / TCP(sport=3000 + i, dport=23, flags="S", seq=i, window=512); p.time = t; pk.append(p); t += 0.01
    save("263.mirai_telnet_scan.benign.pcap", pk)

IAC_NEG = bytes([255, 253, 24, 255, 253, 32, 255, 253, 35, 255, 253, 39])
def telnet_session(cli, srv, sport, dport, t, user, pw, ok, cmds=()):
    fl = Flow(cli, srv, sport, dport, t)
    fl.sdata(IAC_NEG); fl.cdata(bytes([255, 252, 24, 255, 252, 32, 255, 252, 35, 255, 252, 39]))
    fl.sdata(b"\r\n(none) login: ")
    fl.cdata(user + b"\r\n", dt=0.05)
    fl.sdata(b"Password: ")
    fl.cdata(pw + b"\r\n", dt=0.05)
    if ok:
        fl.sdata(b"\r\n\r\nBusyBox v1.12.1 (2014-03-20) built-in shell (ash)\r\n# ")
        for c in cmds:
            fl.cdata(c + b"\r\n", dt=0.05); fl.sdata(b"\r\n# ")
    else:
        fl.sdata(b"\r\nLogin incorrect\r\n")
    return fl.close(), fl.t
def mirai_brute():
    creds = [(b"root", b"xc3511"), (b"root", b"vizxv"), (b"admin", b"admin"), (b"root", b"888888"), (b"root", b"xmhdipc"), (b"root", b"default"), (b"root", b"juantech")]
    pk, t, sp = [], T0, 38000
    for i, (u, p) in enumerate(creds):
        ok = i == len(creds) - 1
        cmds = (b"enable", b"system", b"shell", b"sh", b"/bin/busybox MIRAI") if ok else ()
        s, t2 = telnet_session(BOT, DEV1, sp + i, 23, t, u, p, ok, cmds); pk += s
        t = t2 + 0.3
    save("262.mirai_telnet_bruteforce.attack.pcap", pk)
    # benign: an administrator logs in (typo, then success) and runs commands; another user on 2323
    pk, t = [], T0
    s, t = telnet_session(PC1, DEV2, 51000, 23, t, b"admin", b"Adm1n-typo", False); pk += s; t += 20
    s, t = telnet_session(PC1, DEV2, 51001, 23, t, b"admin", b"Adm1n-2024!", True, (b"uptime", b"cat /proc/meminfo", b"exit")); pk += s
    s, t = telnet_session(PC1, DEV1, 51002, 2323, t + 60, b"operator", b"S3cure-pw", True, (b"ps", b"exit")); pk += s
    save("262.mirai_telnet_bruteforce.benign.pcap", pk)

fuzz(); video(); arp(); ssdp(); mirai_scan(); mirai_brute()
