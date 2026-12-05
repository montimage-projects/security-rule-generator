#!/bin/bash
W=~/experiments/attack-us26-b2/rulegen/snort-G2
. ~/experiments/attack-us26-b2/bin/env.sh
S=$SRG/skills/snort-rule-generator/scripts
cd $W/repo
CLD=$CYBERLAB_DIR/skills/cyberlab/scripts
echo "##### 1091201"
$S/test_rule.sh --rule rules/1091201.sg2_caldera_ftp_exfil.rules --sid 1091201 --evidence $W/evidence/profiles-1091201 --attack labs/1091201.sg2_caldera_ftp_exfil/out/attack.pcap --benign labs/1091201.sg2_caldera_ftp_exfil/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091201.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091201.log
echo "##### 1091203"
$S/test_rule.sh --rule rules/1091203.sg2_icmp_echo_exfil.rules --sid 1091203 --evidence $W/evidence/profiles-1091203 --attack labs/1091203.sg2_hping3_icmp_exfil/out/attack.pcap --benign labs/1091203.sg2_hping3_icmp_exfil/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091203.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091203.log
echo "##### 1091205"
$S/test_rule.sh --rule rules/1091205.sg2_dnscat2_direct.rules --sid 1091205 --evidence $W/evidence/profiles-1091205 --attack labs/1091205.sg2_dnscat2/out/attack-direct.pcap --benign labs/1091205.sg2_dnscat2/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091205.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091205.log
echo "##### 1091206"
$S/test_rule.sh --rule rules/1091206.sg2_dns_hex_tunnel.rules --sid 1091206 --evidence $W/evidence/profiles-1091206 --attack labs/1091205.sg2_dnscat2/out/attack-plain.pcap --attack labs/1091205.sg2_dnscat2/out/attack.pcap --benign labs/1091205.sg2_dnscat2/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091206.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091206.log
echo "##### 1091209"
$S/test_rule.sh --rule rules/1091209.sg2_knockd_default_seq.rules --sid 1091209 --evidence $W/evidence/profiles-1091209 --attack labs/1091209.sg2_knockd/out/attack.pcap --benign labs/1091209.sg2_knockd/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091209.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091209.log
echo "##### 1091211"
$S/test_rule.sh --rule rules/1091211.sg2_teamviewer_tcp.rules --sid 1091211 --evidence $W/evidence/profiles-1091211 --attack labs/1091211.sg2_teamviewer/out/attack-tcp.pcap --benign labs/1091211.sg2_teamviewer/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091211.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091211.log
echo "##### 1091212"
$S/test_rule.sh --rule rules/1091212.sg2_teamviewer_udp.rules --sid 1091212 --evidence $W/evidence/profiles-1091212 --attack labs/1091211.sg2_teamviewer/out/attack-udp.pcap --benign labs/1091211.sg2_teamviewer/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091212.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091212.log
echo "##### 1091213"
$S/test_rule.sh --rule rules/1091213.sg2_teamviewer_dns.rules --sid 1091213 --evidence $W/evidence/profiles-1091213 --attack labs/1091211.sg2_teamviewer/out/attack-dns.pcap --benign labs/1091211.sg2_teamviewer/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091213.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091213.log
echo "##### 1091215"
$S/test_rule.sh --rule rules/1091215.sg2_dhcpig_deadmac.rules --sid 1091215 --evidence $W/evidence/profiles-1091215 --attack labs/1091215.sg2_dhcpig/out/attack.pcap --benign labs/1091215.sg2_dhcpig/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091215.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091215.log
echo "##### 1091217"
$S/test_rule.sh --rule rules/1091217.sg2_dnschef_spoof.rules --sid 1091217 --evidence $W/evidence/profiles-1091217 --attack labs/1091217.sg2_dnschef/out/attack.pcap --benign labs/1091217.sg2_dnschef/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091217.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091217.log
echo "##### 1091219"
$S/test_rule.sh --rule rules/1091219.sg2_ssh_nonstd.rules --sid 1091219 --evidence $W/evidence/profiles-1091219 --attack labs/1091219.sg2_ssh_nonstd/out/attack.pcap --benign labs/1091219.sg2_ssh_nonstd/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091219.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091219.log
echo "##### 1091221"
$S/test_rule.sh --rule rules/1091221.sg2_nmap_nse_ua.rules --sid 1091221 --evidence $W/evidence/profiles-1091221 --attack labs/1091221.sg2_nmap_vuln/out/attack.pcap --benign labs/1091221.sg2_nmap_vuln/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091221.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091221.log
echo "##### 1091222"
$S/test_rule.sh --rule rules/1091222.sg2_nmap_lowercheck.rules --sid 1091222 --evidence $W/evidence/profiles-1091222 --attack labs/1091221.sg2_nmap_vuln/out/attack.pcap --benign labs/1091221.sg2_nmap_vuln/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091222.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091222.log
echo "##### 1091223"
$S/test_rule.sh --rule rules/1091223.sg2_dirb_probe.rules --sid 1091223 --evidence $W/evidence/profiles-1091223 --attack labs/1091223.sg2_web_dirscan/out/attack-dirb.pcap --benign labs/1091223.sg2_web_dirscan/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091223.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091223.log
echo "##### 1091224"
$S/test_rule.sh --rule rules/1091224.sg2_http_404_burst.rules --sid 1091224 --evidence $W/evidence/profiles-1091224 --attack labs/1091223.sg2_web_dirscan/out/attack-dirb.pcap --attack labs/1091223.sg2_web_dirscan/out/attack-gobuster.pcap --benign labs/1091223.sg2_web_dirscan/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091224.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091224.log
echo "##### 1091225"
$S/test_rule.sh --rule rules/1091225.sg2_gobuster_ua.rules --sid 1091225 --evidence $W/evidence/profiles-1091225 --attack labs/1091223.sg2_web_dirscan/out/attack-gobuster.pcap --benign labs/1091223.sg2_web_dirscan/out/benign.pcap --profiles rule-test --cyberlab $CLD > $W/evidence/profiles-1091225.log 2>&1; echo "exit=$?"
grep -E "^FAIL|^RESULT" $W/evidence/profiles-1091225.log
