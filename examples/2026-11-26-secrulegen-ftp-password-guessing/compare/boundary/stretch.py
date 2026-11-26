# derive window tests from the lab attack.pcap: shift packets so consecutive 530 replies are `gap` s apart (retimed, not a lab capture)
import sys
from scapy.all import rdpcap, wrpcap
src, dst, gap = sys.argv[1], sys.argv[2], float(sys.argv[3])
pk = rdpcap(src)
t0 = float(pk[0].time); out=[]
# 530 reply frames (1-based): 10 23 37 51 65 79 93 107; each frame group k gets offset k*gap
bounds=[10,23,37,51,65,79,93,107]
for i,p in enumerate(pk, start=1):
    k=sum(1 for b in bounds if i>b)
    p.time = float(p.time) + k*gap
    out.append(p)
wrpcap(dst, out)
