#!/usr/bin/env python3
"""Generate benign ARP pcap: normal ARP request/reply pairs, no duplicate MACs."""
from scapy.all import *

pkts = []

# Normal ARP request/reply pair 1
pkt1 = Ether(src="aa:bb:cc:dd:ee:00", dst="ff:ff:ff:ff:ff:ff") / \
       ARP(op="who-has", psrc="192.168.47.100", pdst="192.168.47.1", hwsrc="aa:bb:cc:dd:ee:00", hwdst="00:00:00:00:00:00")
pkts.append(pkt1)
pkt2 = Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:00") / \
       ARP(op="is-at", psrc="192.168.47.1", pdst="192.168.47.100", hwsrc="aa:bb:cc:dd:ee:01", hwdst="aa:bb:cc:dd:ee:00")
pkts.append(pkt2)

# Normal ARP request/reply pair 2 (different IP, different MAC)
pkt3 = Ether(src="aa:bb:cc:dd:ee:00", dst="ff:ff:ff:ff:ff:ff") / \
       ARP(op="who-has", psrc="192.168.47.100", pdst="192.168.47.2", hwsrc="aa:bb:cc:dd:ee:00", hwdst="00:00:00:00:00:00")
pkts.append(pkt3)
pkt4 = Ether(src="aa:bb:cc:dd:ee:02", dst="aa:bb:cc:dd:ee:00") / \
       ARP(op="is-at", psrc="192.168.47.2", pdst="192.168.47.100", hwsrc="aa:bb:cc:dd:ee:02", hwdst="aa:bb:cc:dd:ee:00")
pkts.append(pkt4)

# Normal ARP request/reply pair 3 (another different IP/MAC)
pkt5 = Ether(src="aa:bb:cc:dd:ee:00", dst="ff:ff:ff:ff:ff:ff") / \
       ARP(op="who-has", psrc="192.168.47.100", pdst="192.168.47.3", hwsrc="aa:bb:cc:dd:ee:00", hwdst="00:00:00:00:00:00")
pkts.append(pkt5)
pkt6 = Ether(src="aa:bb:cc:dd:ee:03", dst="aa:bb:cc:dd:ee:00") / \
       ARP(op="is-at", psrc="192.168.47.3", pdst="192.168.47.100", hwsrc="aa:bb:cc:dd:ee:03", hwdst="aa:bb:cc:dd:ee:00")
pkts.append(pkt6)

wrpcap("benign.pcap", pkts)
print(f"Generated {len(pkts)} packets in benign.pcap")
