# Sends ICMP echo requests with the Windows ping payload (32 bytes, "abcdefghijklmnopqrstuvwabcdefghi"), as Windows ping.exe does.
import sys
from scapy.all import IP, ICMP, Raw, sr1, conf
conf.verb = 0
for seq in range(1, 5):
    sr1(IP(dst=sys.argv[1]) / ICMP(id=1, seq=seq) / Raw(b"abcdefghijklmnopqrstuvwabcdefghi"), timeout=1)
