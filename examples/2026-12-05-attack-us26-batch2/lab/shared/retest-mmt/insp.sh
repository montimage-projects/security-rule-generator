T=~/experiments/attack-us26-b2/refresh/retest-mmt/traces
ts() { docker run --rm --network none -v $T:$T:ro cyberlab/tools:local tshark -r "$@"; }
echo "== qwinsta smb2 cmds"; ts $T/samba-ad__qwinsta.pcap -Y smb2 -T fields -e frame.number -e ip.src -e smb2.cmd -e smb2.filename -e smb2.nt_status -e smb2.flags.response -e smb2.sesid 2>&1 | head -40
echo "== qwinsta dcerpc"; ts $T/samba-ad__qwinsta.pcap -Y dcerpc 2>&1 | head
echo "== qwinsta encrypted?"; ts $T/samba-ad__qwinsta.pcap -Y smb2.transform 2>&1 | head -3
echo "== fixed ch"; ts $T/forced-auth__fixed-challenge.pcap -Y ntlmssp.messagetype==2 -T fields -e frame.number -e ntlmssp.ntlmserverchallenge -e tcp.srcport 2>&1
ts $T/forced-auth__fixed-challenge-smb1.pcap -Y ntlmssp.messagetype==2 -T fields -e frame.number -e ntlmssp.ntlmserverchallenge -e tcp.srcport 2>&1
echo "== random"; ts $T/forced-auth__random-challenge.pcap -Y ntlmssp.messagetype==2 -T fields -e ntlmssp.ntlmserverchallenge 2>&1
echo "== loic udp"; ts $T/loic__udp.pcap -q -z conv,udp 2>&1 | head -12; ts $T/loic__udp.pcap -Y udp -T fields -e frame.time_relative -e data.data 2>&1 | sed -n '1p;100p;200p' | cut -c1-200
echo "== loic tcp/http"; ts $T/loic__tcp.pcap -q -z conv,tcp 2>&1 | head -12; ts $T/loic__http.pcap -q -z conv,tcp 2>&1 | head -8; ts $T/loic__http.pcap -Y http.request -T fields -e frame.time_relative -e http.request.uri -e http.user_agent 2>&1 | sed -n '1p;$p'
