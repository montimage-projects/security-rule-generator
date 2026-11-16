#!/usr/bin/env python3
"""Generate attack pcap for ARP spoofing detection (Rule 230).

Creates:
- 1 ARP Request (op=1) for target IP 192.168.1.1
- 2 ARP Replies (op=2) for the same target IP, each with a different sender MAC
  - Reply 1: sender MAC = aa:bb:cc:dd:ee:01
  - Reply 2: sender MAC = aa:bb:cc:dd:ee:02 (different - the spoof!)
All within a 5-second window.
"""

from scapy.all import Ether, ARP, wrpcap, rdpcap

target_ip = "192.168.1.1"
querier_ip = "192.168.1.100"
querier_mac = "00:11:22:33:44:55"
attacker_mac1 = "aa:bb:cc:dd:ee:01"
attacker_mac2 = "aa:bb:cc:dd:ee:02"

# ARP Request
pkt1 = Ether(src=querier_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=querier_ip, pdst=target_ip, hwsrc=querier_mac, hwdst="00:00:00:00:00:00")

# ARP Reply 1
pkt2 = Ether(src=attacker_mac1, dst=querier_mac) / ARP(op=2, psrc=target_ip, pdst=querier_ip, hwsrc=attacker_mac1, hwdst=querier_mac)

# ARP Reply 2 (different MAC - the spoof!)
pkt3 = Ether(src=attacker_mac2, dst=querier_mac) / ARP(op=2, psrc=target_ip, pdst=querier_ip, hwsrc=attacker_mac2, hwdst=querier_mac)

pkts = [pkt1, pkt2, pkt3]
wrpcap("/tmp/mrg-eval/D-arp/repo/check/lab/230.arp_spoofing/attack.pcap", pkts)

# Verify
loaded = rdpcap("/tmp/mrg-eval/D-arp/repo/check/lab/230.arp_spoofing/attack.pcap")
for i, pkt in enumerate(loaded):
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        print(f"Packet {i+1}: op={arp.op}, hwsrc={arp.hwsrc}, psrc={arp.psrc}, hwdst={arp.hwdst}, pdst={arp.pdst}")
    if pkt.haslayer(Ether):
        print(f"  Ether: src={pkt[Ether].src}, dst={pkt[Ether].dst}")

print(f"\nAttack pcap written: {len(pkts)} packets")
