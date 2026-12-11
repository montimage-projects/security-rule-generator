#!/bin/bash
# Starts the lab servers. MODE selects the one service that differs per technique:
#   ftp-c2-download -> Metasploit FTP server reimplementation on 21 (else vsftpd)
#   ssh-hw-addition -> Dropbear on 22 (the added device's SSH server; else OpenSSH)
#   nc-exfil        -> netcat listener on 8080 (else Python http.server on 8080)
#   dns-fastflux    -> rotate www.flux.invalid A records every 2 s (fast flux)
set -u
MODE=${MODE:-none}
ssh-keygen -A >/dev/null 2>&1
if [ "$MODE" = ssh-hw-addition ]; then
  mkdir -p /etc/dropbear
  dropbear -R -F -E -p 22 &
else
  /usr/sbin/sshd -D -e &
fi
if [ "$MODE" = ftp-c2-download ]; then
  python3 /lab/msf_ftp_server.py /srv/msfftp 198.51.100.130 &
else
  /usr/sbin/vsftpd /etc/vsftpd.conf &
fi
if [ "$MODE" = nc-exfil ]; then
  ( nc -l -p 8080 -q 2 > /tmp/received.txt; echo "nc listener got $(wc -c </tmp/received.txt) bytes" ) &
else
  ( cd /srv/www && python3 -m http.server 8080 --bind 0.0.0.0 ) >/dev/null 2>&1 &
fi
( cd /srv/www && python3 -m http.server 80 --bind 0.0.0.0 ) >/dev/null 2>&1 &
/usr/sbin/in.tftpd --foreground --listen --address 0.0.0.0:69 --secure --create --user tftp /srv/tftp &
/usr/sbin/snmpd -f -Lo -C -c /lab/snmpd.conf udp:161 &
/usr/sbin/named -f -u bind -c /lab/named.conf &
sleep 3
if [ "$MODE" = dns-fastflux ]; then
  ( i=0
    while true; do
      i=$((i+1)); upd="update delete www.flux.invalid A"$'\n'
      for k in 0 1 2 3 4; do upd+="update add www.flux.invalid 30 A 203.0.113.$(( (i*5+k) % 200 + 20 ))"$'\n'; done
      printf '%ssend\n' "$upd" | nsupdate -l >/dev/null 2>&1
      sleep 2
    done ) &
fi
touch /tmp/ready
wait
