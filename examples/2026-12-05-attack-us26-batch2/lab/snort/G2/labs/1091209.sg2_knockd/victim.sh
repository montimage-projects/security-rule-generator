#!/bin/bash
# knockd 0.8 (Kali) with the packaged sequences (openSSH 7000,8000,9000 / closeSSH 9000,8000,7000 / openHTTPS 12345,54321,24680,13579);
# the iptables commands are replaced by a log line (no NET_ADMIN in the lab). sshd on 22; benign mode adds a web app on 8000 and an API on 9000.
ssh-keygen -A >/dev/null; mkdir -p /run/sshd; /usr/sbin/sshd -p 22
cat > /tmp/knockd.conf <<'EOF'
[options]
	LogFile = /tmp/knockd.log
	Interface = eth0
[openSSH]
	sequence    = 7000,8000,9000
	seq_timeout = 5
	command     = /bin/echo open %IP%
	tcpflags    = syn
[closeSSH]
	sequence    = 9000,8000,7000
	seq_timeout = 5
	command     = /bin/echo close %IP%
	tcpflags    = syn
[openHTTPS]
	sequence    = 12345,54321,24680,13579
	seq_timeout = 5
	command     = /bin/echo https %IP%
	tcpflags    = syn
EOF
case "$1" in
  attack) exec knockd -c /tmp/knockd.conf -i eth0 -v -D ;;
  benign) mkdir -p /srv/www && echo ok > /srv/www/index.html && cd /srv/www && (python3 -m http.server 9000 >/dev/null 2>&1 &) && exec python3 -m http.server 8000 ;;
  *) echo "unknown mode $1" >&2; exit 2;;
esac
