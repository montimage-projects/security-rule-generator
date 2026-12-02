
from scapy.all import *
a,b='192.168.1.10','192.168.1.20'
p=[]
p+= [Ether()/IP(src=a,dst=b)/TCP(sport=40000,dport=80,flags='S',seq=100)]
p+= [Ether()/IP(src=b,dst=a)/TCP(sport=80,dport=40000,flags='SA',seq=500,ack=101)]
p+= [Ether()/IP(src=a,dst=b)/TCP(sport=40000,dport=80,flags='A',seq=101,ack=501)]
p+= [Ether()/IP(src=a,dst=b)/TCP(sport=40000,dport=80,flags='PA',seq=101,ack=501)/(b'BIGX'+b'A'*400)]
p+= [Ether()/IP(src=a,dst=b)/TCP(sport=40000,dport=80,flags='PA',seq=505,ack=501)/(b'SMALL'+b'B'*40)]
p+= [Ether()/IP(src=a,dst=b)/UDP(sport=5000,dport=1900)/(b'UBIG'+b'C'*300)]
p+= [Ether()/IP(src=a,dst=b)/UDP(sport=5000,dport=1900)/(b'USMA'+b'C'*30)]
for i,x in enumerate(p): x.time=1000+i*0.01
wrpcap('trunc_full.pcap',p)
