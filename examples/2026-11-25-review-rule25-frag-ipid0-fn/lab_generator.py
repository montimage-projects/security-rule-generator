"""Generator for the rule-25 lab. Usage: frag.py <victim> <mode>
attack-id0     3 UDP datagrams, IP ID 0, each as 2 overlapping fragments sent in reverse order
attack-id8738  the same with IP ID 8738 (0x2222, the stock check's value)
benign-id0     real kernel traffic (DF ID-0 UDP, TCP sessions, a kernel-fragmented datagram) plus
               3 non-overlapping ID-0 datagrams sent last fragment first, each followed by a kernel
               DF ID-0 UDP packet to the same host within 2 ms
Overlap shape (same as the stock 25.ip_frag_overlap_reverse check): last fragment at offset 16 with
32 data bytes (MF=0), then the first fragment at offset 0 with 24 data bytes (MF=1): bytes 16-23
are sent twice, with different content.
"""
import socket, sys, time
from scapy.all import IP, UDP, Raw, conf

victim, mode = sys.argv[1], sys.argv[2]
time.sleep(2)
dst = socket.gethostbyname(victim)
conf.verb = 0
l3 = conf.L3socket()


def overlap_datagram(ip_id, sport):
    udp = bytes(UDP(sport=sport, dport=9999, len=48, chksum=0) / Raw(b"A" * 40))
    last = IP(dst=dst, id=ip_id, flags=0, frag=16 // 8, proto=17) / Raw(udp[16:48])
    first_data = udp[:16] + b"B" * 8            # conflicting content for bytes 16-23
    first = IP(dst=dst, id=ip_id, flags="MF", frag=0, proto=17) / Raw(first_data)
    l3.send(last)
    time.sleep(0.0005)
    l3.send(first)


def attack(ip_id):
    for i in range(3):
        overlap_datagram(ip_id, 40000 + i)
        time.sleep(0.2)


def benign():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)   # unconnected: Linux sends DF + ID 0
    for i in range(3):
        u.sendto(b"x" * 200, (dst, 9999))
        time.sleep(0.05)
    for i in range(3):
        t = socket.create_connection((dst, 8080), timeout=5)
        t.sendall(b"hello %d\n" % i)
        t.recv(4096)
        t.close()
        time.sleep(0.05)
    big = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    big.setsockopt(socket.IPPROTO_IP, 10, 0)                 # IP_MTU_DISCOVER = IP_PMTUDISC_DONT: no DF
    big.sendto(b"y" * 4000, (dst, 9999))                  # fragmented by the kernel, in order
    time.sleep(0.2)
    for i in range(3):
        udp = bytes(UDP(sport=41000 + i, dport=9999, len=72, chksum=0) / Raw(b"z" * 64))
        last = IP(dst=dst, id=0, flags=0, frag=64 // 8, proto=17) / Raw(udp[64:])
        first = IP(dst=dst, id=0, flags="MF", frag=0, proto=17) / Raw(udp[:64])
        l3.send(last)
        time.sleep(0.0005)
        l3.send(first)
        u.sendto(b"x" * 200, (dst, 9999))                # kernel DF ID-0 packet right after
        time.sleep(0.2)


if mode == "attack-id0":
    attack(0)
elif mode == "attack-id8738":
    attack(8738)
elif mode == "benign-id0":
    benign()
else:
    sys.exit("unknown mode %s" % mode)
time.sleep(0.5)
print("done", mode)
