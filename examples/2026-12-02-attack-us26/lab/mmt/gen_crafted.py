#!/usr/bin/env python3
"""Crafted (synthetic) pcaps for the issue #91 (attack-us26) MMT rules that no cyberlab lab can produce.
Written from tool sources, man pages and RFCs only; no dataset pcap, CSV or label was opened.
Every trace is labelled crafted: its timing comes from the sources cited per function, not from a real run.

Usage: python3 gen_crafted.py <outdir>     (fixed seed and epoch: the output is reproducible byte for byte)
"""
import os, random, sys
from scapy.all import Ether, IP, TCP, UDP, ICMP, Raw, wrpcap

random.seed(91)
OUT = sys.argv[1] if len(sys.argv) > 1 else "."
os.makedirs(OUT, exist_ok=True)
T0 = 1764700000.0

def mac(n): return "02:00:00:00:%02x:%02x" % (n >> 8 & 0xff, n & 0xff)
GW = mac(1)

class Flow:
    """A TCP connection with a real three-way handshake; packets carry timestamps."""
    def __init__(self, c, s, sport, dport, t):
        self.c, self.s, self.sp, self.dp, self.t, self.pkts = c, s, sport, dport, t, []
        self.ce, self.se = Ether(src=mac(10), dst=GW), Ether(src=GW, dst=mac(10))
        self.cs, self.ss = random.randrange(1 << 31), random.randrange(1 << 31)
        opts = [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1, 0)), ("NOP", None), ("WScale", 7)]
        self._add(self.ce / IP(src=c, dst=s) / TCP(sport=sport, dport=dport, flags="S", seq=self.cs, window=64240, options=opts), 0.0005)
        self._add(self.se / IP(src=s, dst=c) / TCP(sport=dport, dport=sport, flags="SA", seq=self.ss, ack=self.cs + 1, window=65160, options=[("MSS", 1460)]), 0.0005)
        self.cs += 1; self.ss += 1
        self._add(self.ce / IP(src=c, dst=s) / TCP(sport=sport, dport=dport, flags="A", seq=self.cs, ack=self.ss, window=502), 0.001)
    def _add(self, p, dt):
        p.time = self.t; self.t += dt; self.pkts.append(p)
    def cdata(self, data, dt=0.002):
        self._add(self.ce / IP(src=self.c, dst=self.s) / TCP(sport=self.sp, dport=self.dp, flags="PA", seq=self.cs, ack=self.ss, window=502) / Raw(data), dt)
        self.cs += len(data)
        self._add(self.se / IP(src=self.s, dst=self.c) / TCP(sport=self.dp, dport=self.sp, flags="A", seq=self.ss, ack=self.cs, window=509), dt)
    def sdata(self, data, dt=0.002):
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

# ------------------------------------------------------------ 267 host sweep
# nmap host discovery (https://nmap.org/book/man-host-discovery.html): to every address of the target range it sends
# ICMP echo, TCP SYN to 443, TCP ACK to 80 and ICMP timestamp; a SYN scan of a subnet sends SYNs to every live host.
# Attack: 192.0.2.66 sweeps 198.51.100.0/24 (254 hosts) in about 2.5 s; 6 hosts answer SYN-ACK, the rest RST or nothing.
def sweep():
    A, NET = "192.0.2.66", "198.51.100."
    pk, t = [], T0
    for h in range(1, 255):
        d = NET + str(h)
        pk.append(Ether(src=mac(66), dst=GW) / IP(src=A, dst=d) / ICMP(type=8, id=0x4242, seq=h)); pk[-1].time = t
        p = Ether(src=mac(66), dst=GW) / IP(src=A, dst=d) / TCP(sport=51111, dport=443, flags="S", seq=random.randrange(1 << 31), window=1024, options=[("MSS", 1460)]); p.time = t + 0.0002; pk.append(p)
        p = Ether(src=mac(66), dst=GW) / IP(src=A, dst=d) / TCP(sport=51111, dport=80, flags="A", ack=0, window=1024); p.time = t + 0.0004; pk.append(p)
        if h % 40 == 7:
            p = Ether(src=GW, dst=mac(66)) / IP(src=d, dst=A) / TCP(sport=443, dport=51111, flags="SA", window=65160); p.time = t + 0.001; pk.append(p)
        t += 0.01
    save("267.tcp_host_sweep.attack.pcap", pk)
    # benign: a workstation loading pages from 40 servers on 40 different networks, and an admin opening
    # SSH to 6 hosts of its own /24, 2 s apart
    C = "10.1.2.30"
    pk, t = [], T0
    for i in range(40):
        f = Flow(C, "203.0.113.%d" % (i + 1) if i < 4 else "%d.%d.%d.10" % (20 + i, i * 3 % 250, i * 7 % 250), 40000 + i, 443 if i % 2 else 80, t)
        f.cdata(b"GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n"); f.sdata(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        pk += f.close(); t += 0.05
    for i in range(6):
        f = Flow(C, "10.1.2.%d" % (100 + i), 50000 + i, 22, t); f.sdata(b"SSH-2.0-OpenSSH_9.6\r\n"); pk += f.close(); t += 2
    save("267.tcp_host_sweep.benign.pcap", pk)

# ------------------------------------------------------------ 268 BSD r-services
# rshd(8) (https://man.freebsd.org/cgi/man.cgi?query=rshd&sektion=8): the client sends the stderr port as ASCII digits
# and a NUL, then locuser NUL, remuser NUL, command NUL; rcmd(3) writes the port first, so it is often its own segment.
# RFC 1282 (rlogin): NUL, client user NUL, server user NUL, terminal/speed NUL. rexec (512): port NUL, user NUL,
# password NUL, command NUL (same layout as rsh, with a password instead of the local user).
def rservices():
    A, V = "192.0.2.66", "198.51.100.20"
    pk, t = [], T0
    f = Flow(A, V, 1022, 514, t); f.cdata(b"1021\x00"); f.cdata(b"root\x00root\x00id\x00"); f.sdata(b"\x00"); f.sdata(b"uid=0(root) gid=0(root)\n"); pk += f.close(); t += 1
    f = Flow(A, V, 1020, 514, t); f.cdata(b"0\x00guest\x00admin\x00cat /etc/passwd\x00"); f.sdata(b"\x01Permission denied.\n"); pk += f.close(); t += 1
    f = Flow(A, V, 1019, 513, t); f.cdata(b"\x00"); f.cdata(b"root\x00root\x00xterm/38400\x00"); f.sdata(b"\x00"); f.sdata(b"Password: "); pk += f.close(); t += 1
    f = Flow(A, V, 45000, 512, t); f.cdata(b"\x00admin\x00admin\x00uname -a\x00"); f.sdata(b"\x01Login incorrect.\n"); pk += f.close(); t += 1
    save("268.bsd_rservices_remote_shell.attack.pcap", pk)
    # benign: syslog over TCP 514 (RFC 6587 framing, LF and NUL trailers), an interactive rlogin session's keystrokes
    # after setup (no setup in this trace), and a random-data client on 512
    pk, t = [], T0
    f = Flow("10.1.2.40", V, 41000, 514, t)
    for i in range(10):
        f.cdata(b"<34>Oct 11 22:14:15 host su: 'su root' failed for alice on /dev/pts/8\n")
    f.cdata(b"<13>Dec  2 10:00:00 host app: message with NUL trailer\x00")
    pk += f.close(); t += 1
    f = Flow("10.1.2.41", V, 41001, 513, t)
    for k in [b"l", b"s", b"\r", b"exit\r"]: f.cdata(k)
    pk += f.close(); t += 1
    f = Flow("10.1.2.42", V, 41002, 512, t); f.cdata(bytes(random.randrange(256) for _ in range(64))); pk += f.close()
    save("268.bsd_rservices_remote_shell.benign.pcap", pk)

# ------------------------------------------------------------ background (mixed-traffic check)
# Normal traffic of many hosts at once, merged into every attack pcap by run_tests.sh to check that the rules keep their
# counts when other flows share their state tables, and that the background alone raises nothing. Over 4 s:
# 80 keep-alive HTTP clients (3 GETs each, search parameters with quotes and & ; | characters), 100 DNS queries from
# ephemeral ports with answers, 10 key-value clients with 20 small request/reply pairs each, 3 busy key-value clients
# with 500 small request/reply pairs in 0.8 s (over 200 small segments in one second, each answered: the reply-ratio
# case of rule 277), 30 UDP SIP-like exchanges.
def background():
    pk = []
    words = ["network+monitoring", "O%27Reilly+books", "fish+%26+chips", "salt%3B+pepper", "rock+%7C+roll", "select+a+plan", "page%3D2"]
    for i in range(80):
        t = T0 + random.random() * 3.5
        f = Flow("10.1.%d.%d" % (i // 200, i % 200 + 10), "10.2.0.%d" % (i % 20 + 1), 40000 + i, 80, t)
        for k in range(3):
            f.cdata(("GET /index.html?q=%s&page=%d HTTP/1.1\r\nHost: intranet.invalid\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0\r\nAccept: text/html\r\nAccept-Language: en\r\n\r\n" % (random.choice(words), k)).encode(), dt=0.01)
            f.sdata(b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 2\r\n\r\nok", dt=0.01)
        pk += f.close()
    for i in range(100):
        t = T0 + random.random() * 4
        c, sp = "10.3.%d.%d" % (i // 200, i % 200 + 10), random.randint(32768, 60999)
        q = Ether(src=mac(20), dst=GW) / IP(src=c, dst="10.2.0.53") / UDP(sport=sp, dport=53) / Raw(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04host\x07invalid\x00\x00\x01\x00\x01"); q.time = t
        r = Ether(src=GW, dst=mac(20)) / IP(src="10.2.0.53", dst=c) / UDP(sport=53, dport=sp) / Raw(b"\x12\x34\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00"); r.time = t + 0.002
        pk += [q, r]
    for i in range(13):
        n, dt = (500, 0.0004) if i < 3 else (20, 0.0015)
        f = Flow("10.4.0.%d" % (i + 10), "10.2.0.30", 50000 + i, 6379, T0 + random.random() * 2.5)
        for k in range(n):
            f.cdata(b"*1\r\n$4\r\nPING\r\n", dt=dt); f.sdata(b"+PONG\r\n", dt=dt)
        pk += f.close()
    for i in range(30):
        t = T0 + random.random() * 4
        c, sp = "10.5.0.%d" % (i + 10), random.randint(32768, 60999)
        for k in range(3):
            q = Ether(src=mac(21), dst=GW) / IP(src=c, dst="10.2.0.40") / UDP(sport=sp, dport=5060) / Raw(b"OPTIONS sip:lab.invalid SIP/2.0\r\n\r\n"); q.time = t + k * 0.5
            r = Ether(src=GW, dst=mac(21)) / IP(src="10.2.0.40", dst=c) / UDP(sport=5060, dport=sp) / Raw(b"SIP/2.0 200 OK\r\n\r\n"); r.time = t + k * 0.5 + 0.003
            pk += [q, r]
    save("background.pcap", pk)

if __name__ == "__main__":
    for fn in sys.argv[2:] or ["sweep", "rservices", "background"]:
        globals()[fn]()
