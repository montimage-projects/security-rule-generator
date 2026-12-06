set -e
mkdir -p /run/sshd; ssh-keygen -A >/dev/null
/usr/sbin/sshd -p 22
exec knockd -i eth0 -c /etc/knockd.conf -D -v
