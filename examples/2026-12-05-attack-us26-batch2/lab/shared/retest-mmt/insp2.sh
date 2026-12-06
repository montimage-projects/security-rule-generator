T=~/experiments/attack-us26-b2/refresh/retest-mmt/traces
ts() { docker run --rm --network none -v $T:$T:ro cyberlab/tools:local tshark -r "$@"; }
echo "== psexec dcerpc"; ts $T/samba-ad__psexec.pcap -Y "dcerpc" -T fields -e frame.number -e frame.time_relative -e dcerpc.pkt_type -e dcerpc.opnum -e dcerpc.cn_bind_to_uuid -e dcerpc.auth_level 2>&1 | head -30
echo "== psexec smb2 create"; ts $T/samba-ad__psexec.pcap -Y "smb2.cmd==5 && smb2.flags.response==0" -T fields -e frame.number -e smb2.filename 2>&1 | head
echo "== trust ldap"; ts $T/samba-ad__trust-discovery.pcap -Y "ldap" -T fields -e frame.number -e frame.time_relative -e tcp.srcport -e tcp.dstport -e ldap.protocolOp -e ldap.filter -e ldap.sasl_buffer_length 2>&1 | head -40
echo "== dcsync dcerpc"; ts $T/samba-ad__dcsync.pcap -Y "dcerpc" -T fields -e frame.number -e tcp.dstport -e dcerpc.pkt_type -e dcerpc.opnum -e dcerpc.cn_bind_to_uuid -e dcerpc.auth_level 2>&1 | head -30
echo "== nopriv"; ts $T/samba-ad__dcsync-nopriv.pcap -Y "dcerpc" -T fields -e frame.number -e dcerpc.pkt_type -e dcerpc.opnum -e dcerpc.auth_level 2>&1 | head
