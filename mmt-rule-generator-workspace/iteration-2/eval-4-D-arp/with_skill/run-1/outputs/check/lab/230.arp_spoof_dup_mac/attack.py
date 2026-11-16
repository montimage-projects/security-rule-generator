#!/usr/bin/env python3
"""Generate ARP spoofing pcap: one ARP request answered by two replies with different MACs."""
from scapy.all import *

# Scenario:
# - A victim (192.168.47.100) sends an ARP request: "Who has 192.168.47.1?"
# - A legitimate gateway (192.168.47.1, MAC aa:bb:cc:dd:ee:01) replies
# - An attacker (192.168.47.200, MAC aa:bb:cc:dd:ee:02) also replies with a different MAC for the same IP
# This is classic ARP poisoning

pkts = []

# Packet 1: ARP request from victim
pkt1 = Ether(src="aa:bb:cc:dd:ee:00", dst="ff:ff:ff:ff:ff:ff") / \
       ARP(op="who-has", psrc="192.168.47.100", pdst="192.168.47.1", hwsrc="aa:bb:cc:dd:ee:00", hwdst="00:00:00:00:00:00")
pkts.append(pkt1)

# Packet 2: Legitimate ARP reply from gateway
pkt2 = Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:00") / \
       ARP(op="is-at", psrc="192.168.47.1", pdst="192.168.47.100", hwsrc="aa:bb:cc:dd:ee:01", hwdst="aa:bb:cc:dd:ee:00")
pkts.append(pkt2)

# Packet 3: Spoofed ARP reply from attacker (different MAC for same IP!)
pkt3 = Ether(src="aa:bb:cc:dd:ee:02", dst="aa:bb:cc:dd:ee:00") / \
       ARP(op="is-at", psrc="192.168.47.1", pdst="192.168.47.100", hwsrc="aa:bb:cc:dd:ee:02", hwdst="aa:bb:cc:dd:ee:00")
pkts.append(pkt3)

# Packet 4: Another spoofed reply from yet another MAC (third different MAC)
pkt4 = Ether(src="aa:bb:cc:dd:ee:03", dst="aa:bb:cc:dd:ee:00") / \
       ARP(op="is-at", psrc="192.168.47.1", pdst="192.168.47.100", hwsrc="aa:bb:cc:dd:ee:03", hwdst="aa:bb:cc:dd:ee:00")
pkts.append(pkt4)

wrpcap("attack.pcap", pkts)
print(f"Generated {len(pkts)} packets in attack.pcap")
