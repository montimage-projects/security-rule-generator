cd ~/datasets/kitsune/extracted
echo "== SYN DoS: SYNs to 192.168.100.5 in the execute part (post-hoc)"
tshark -n -r "syn_dos/SYN DoS_pcap.pcap" -Y "frame.number>=1000001 && ip.dst==192.168.100.5 && tcp.flags==0x002" -T fields -e frame.time_epoch -e tcp.dstport -e tcp.hdr_len -e tcp.window_size_value \
 | awk '{s=int($1); c[s]++; p[$2]++; h[$3]++; n++} END{m=0; for(k in c){if(c[k]>m)m=c[k]; if(c[k]>=40)o++}; print "syns",n,"max_per_wallsecond",m,"seconds_with_>=40",o+0; for(k in p) if(p[k]>100) print "dport",k,p[k]; for(k in h) print "tcp_hdr_len",k,h[k]}'
echo "== Fuzzing: attacker 192.168.100.222 -> camera (post-hoc)"
tshark -n -r fuzzing/Fuzzing_pcap.pcapng -Y "frame.number>=1000001 && ip.src==192.168.100.222" -T fields -e _ws.col.Protocol -e udp.dstport -e tcp.dstport -e ip.flags.mf -e ip.frag_offset | sort | uniq -c | sort -rn | head -8
echo "== SSL renegotiation: TLS records from 192.168.3.11 (post-hoc)"
tshark -n -r "ssl_renegotiation/SSL Renegotiation_pcap.pcap" -Y "frame.number>=1000001 && ip.src==192.168.3.11 && tcp" -T fields -e tcp.dstport -e tcp.srcport | awk '{print ($1<1024?$1:"hi")"/"($2<1024?$2:"hi")}' | sort | uniq -c | sort -rn | head -5
