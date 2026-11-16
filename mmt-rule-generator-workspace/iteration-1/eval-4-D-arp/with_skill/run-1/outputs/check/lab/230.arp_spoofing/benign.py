#!/usr/bin/env python3
"""Generate benign pcap for ARP (Rule 230).

Creates:
- 1 ARP Request (op=1) for target IP 192.168.1.1
- 1 ARP Reply (op=2) for the same target IP with a single sender MAC
Normal ARP resolution — no spoofing.
"""

from scapy.all import Ether, ARP, wrpcap, rdpcap

target_ip = "192.168.1.1"
querier_ip = "192.168.1.100"
querier_mac = "00:11:22:33:44:55"
legit_mac = "aa:bb:cc:dd:ee:01"

# ARP Request
pkt1 = Ether(src=querier_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=querier_ip, pdst=target_ip, hwsrc=querier_mac, hwdst="00:00:00:00:00:00")

# ARP Reply - single legitimate reply
pkt2 = Ether(src=legit_mac, dst=querier_mac) / ARP(op=2, psrc=target_ip, pdst=querier_ip, hwsrc=legit_mac, hwdst=querier_mac)

pkts = [pkt1, pkt2]
wrpcap("/tmp/mrg-eval/D-arp/repo/check/lab/230.arp_spoofing/benign.pcap", pkts)

# Verify
loaded = rdpcap("/tmp/mrg-eval/D-arp/repo/check/lab/230.arp_spoofing/benign.pcap")
for i, pkt in enumerate(loaded):
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        print(f"Packet {i+1}: op={arp.op}, hwsrc={arp.hwsrc}, psrc={arp.psrc}, hwdst={arp.hwdst}, pdst={arp.pdst}")
    if pkt.haslayer(Ether):
        print(f"  Ether: src={pkt[Ether].src}, dst={pkt[Ether].dst}")

print(f"\nBenign pcap written: {len(pkts)} packets")
