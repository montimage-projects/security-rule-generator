# snort-G2 shared lab tool image (issue #91 batch 2). Built once on the DGX, referenced by tag from each lab.
FROM kalilinux/kali-rolling@sha256:84f3e2652478d27ec240743a5935be6948c409e099207f407517f7891ab56321
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nmap=7.991+dfsg-1kali1 dirb=2.22+dfsg-7+b1 gobuster=3.8.2-1 hping3=3.a2.ds2-11~kali1 \
      dnschef=0.4+git20190327-0kali4 dhcpig=2.7.3-1 knockd=0.8-2+b6 openvpn=2.7.8-1 \
      openssh-client=1:10.6p2-1 openssh-server=1:10.6p2-1 dnscat2-server=0.07-0kali2 dnscat2-client=0.07-0kali2 \
      python3-scapy=2.8.0+dfsg-1 vsftpd=3.0.5-1 curl=8.23.0-2 ftp=20260211-4 lftp=4.9.3-3 nginx-light=1.30.6-4 \
      python3-dnslib=0.9.25-1 python3-pyftpdlib=2.2.0-1 bind9-dnsutils dnsmasq-base iproute2 iputils-ping procps netcat-openbsd easy-rsa openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
LABEL org.opencontainers.image.title="snortg2-kali-tools" org.opencontainers.image.created="2026-12-05"
