# G4 lab server (issue #91 batch 3, attack-us26-b3-g4): one Ubuntu 24.04 host running the real
# Linux servers the G4 techniques talk to (OpenSSH, Dropbear, vsftpd, tftpd-hpa, net-snmp snmpd,
# BIND 9, netcat, Python http.server) plus a reimplementation of the Metasploit FTP server module.
# Digest-pinned base; package versions are the Ubuntu 24.04 (noble) archive's, recorded from
# dpkg-query in the README. Build has network; the running lab has none.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssh-server dropbear-bin vsftpd tftpd-hpa snmpd bind9 bind9-utils dnsutils \
      netcat-openbsd iptables python3 iproute2 sudo procps \
 && rm -rf /var/lib/apt/lists/*
LABEL org.opencontainers.image.title="attack-us26-b3-g4-server"
COPY . /lab/
RUN bash /lab/setup.sh
HEALTHCHECK --interval=2s --retries=60 CMD test -f /tmp/ready
ENTRYPOINT ["/bin/bash","/lab/entrypoint.sh"]
