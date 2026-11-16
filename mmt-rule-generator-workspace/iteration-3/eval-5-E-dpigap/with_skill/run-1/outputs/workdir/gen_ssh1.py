#!/usr/bin/env python3
"""Generate an SSH-1 client identification pcap for MMT-DPI DPI request."""
from scapy.all import Ether, IP, TCP, Raw, wrpcap

C, S = "10.0.0.1", "10.0.0.2"
Ec = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
Es = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")

# SSH-1.5 client identification string
ssh1_client = b"SSH-1.5-OpenSSH_3.9\r\n"

pkts = []
sport = 40001

# TCP handshake
pkts.append(Ec/IP(src=C, dst=S)/TCP(sport=sport, dport=22, flags="S", seq=100))
pkts.append(Es/IP(src=S, dst=C)/TCP(sport=22, dport=sport, flags="SA", seq=500, ack=101))
pkts.append(Ec/IP(src=C, dst=S)/TCP(sport=sport, dport=22, flags="A", seq=101, ack=501))

# SSH-1 client identification
pkts.append(Ec/IP(src=C, dst=S)/TCP(sport=sport, dport=22, flags="PA", seq=101, ack=501)/Raw(ssh1_client))

# Server response (SSH-1 server identification)
ssh1_server = b"SSH-1.5-OpenSSH_3.9\r\n"
pkts.append(Es/IP(src=S, dst=C)/TCP(sport=22, dport=sport, flags="PA", seq=501, ack=101+len(ssh1_client))/Raw(ssh1_server))

# Final ACK
pkts.append(Ec/IP(src=C, dst=S)/TCP(sport=sport, dport=22, flags="A", seq=101+len(ssh1_client), ack=501+len(ssh1_server)))

wrpcap("/tmp/ssh1_client.pcap", pkts)
print(f"Generated /tmp/ssh1_client.pcap with {len(pkts)} packets")
