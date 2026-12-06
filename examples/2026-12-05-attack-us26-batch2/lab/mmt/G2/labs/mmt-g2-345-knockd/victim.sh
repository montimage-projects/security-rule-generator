#!/bin/sh
# sshd is hidden: TCP 22 is dropped until knockd sees the knock sequence from a source and inserts an ACCEPT for it.
# Other closed ports answer with RST (kernel). HTTP on 8080 is open for the benign trace.
set -e
iptables -A INPUT -p tcp --dport 22 -j DROP
/usr/sbin/sshd
busybox httpd -p 8080 -h /srv/www
exec knockd -i eth0 -c /lab/knockd.conf -v
