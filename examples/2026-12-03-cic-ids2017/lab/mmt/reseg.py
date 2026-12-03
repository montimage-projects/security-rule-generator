#!/usr/bin/env python3
"""Re-segment a lab pcap to a 1500-byte MTU: every TCP segment longer than 1448 payload bytes (the lab captures hold
64 KB segments from TCP segmentation offload) is split into 1448-byte segments with consecutive sequence numbers,
as they would cross a real Ethernet link. Other packets are copied. Usage: reseg.py in.pcap out.pcap"""
import sys
from scapy.all import PcapReader, PcapWriter, IP, TCP, Raw

MSS = 1448
w = PcapWriter(sys.argv[2], linktype=1, sync=True)
for p in PcapReader(sys.argv[1]):
    if IP in p and TCP in p and Raw in p and len(p[Raw].load) > MSS:
        data = bytes(p[Raw].load)
        for off in range(0, len(data), MSS):
            q = p.copy()
            q[TCP].remove_payload()
            q[TCP].seq = (p[TCP].seq + off) & 0xFFFFFFFF
            if off + MSS < len(data):
                q[TCP].flags = str(p[TCP].flags).replace("P", "") or "A"
            q = q / Raw(data[off:off + MSS])
            del q[IP].len, q[IP].chksum, q[TCP].chksum
            q.time = p.time + off * 1e-9
            w.write(q)
    else:
        w.write(p)
w.close()
