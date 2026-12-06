#!/usr/bin/env python3
# One ordinary DHCP client exchange (DISCOVER, then REQUEST for the offered address). Benign baseline.
import sys, random
from scapy.all import Ether, IP, UDP, BOOTP, DHCP, srp1, sendp, get_if_hwaddr, conf
iface = sys.argv[1] if len(sys.argv) > 1 else "eth0"
conf.iface = iface
mac = get_if_hwaddr(iface)
def mac2b(m): return bytes(int(x,16) for x in m.split(":"))
xid = random.randint(1, 0xFFFFFFFF)
disc = (Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")/IP(src="0.0.0.0", dst="255.255.255.255")/
        UDP(sport=68, dport=67)/BOOTP(chaddr=mac2b(mac), xid=xid, flags=0x8000)/
        DHCP(options=[("message-type","discover"),("hostname","benign-pc"),"end"]))
offer = srp1(disc, iface=iface, timeout=6, verbose=0)
if offer and offer.haslayer(BOOTP):
    yiaddr = offer[BOOTP].yiaddr
    sid = None
    for o in offer[DHCP].options:
        if isinstance(o, tuple) and o[0]=="server_id": sid=o[1]
    req = (Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")/IP(src="0.0.0.0", dst="255.255.255.255")/
           UDP(sport=68, dport=67)/BOOTP(chaddr=mac2b(mac), xid=xid, flags=0x8000)/
           DHCP(options=[("message-type","request"),("requested_addr",yiaddr),("server_id",sid),("hostname","benign-pc"),"end"]))
    sendp(req, iface=iface, verbose=0)
    print("benign got offer", yiaddr)
else:
    print("benign no offer")
