# knockd, iptables, OpenSSH server and BusyBox httpd (Debian 12 packages). labuser:labpass is a throwaway lab account.
FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends knockd iptables openssh-server busybox \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd /srv/www && echo '<h1>intranet</h1>' > /srv/www/index.html \
    && useradd -m -s /bin/bash labuser && echo 'labuser:labpass' | chpasswd
