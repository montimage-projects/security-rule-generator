# G4 lab client/attacker (issue #91 batch 3, attack-us26-b3-g4): real Linux client tools
# (nmap, net-snmp tools, tftp-hpa, tnftp, OpenSSH client + sshpass, steghide, dig, netcat, curl)
# plus a reimplementation of Metasploit's snmp_enum request sequence. Digest-pinned base.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      nmap snmp tftp-hpa tnftp curl dnsutils openssh-client sshpass netcat-openbsd \
      python3 python3-pil steghide iproute2 \
 && rm -rf /var/lib/apt/lists/*
LABEL org.opencontainers.image.title="attack-us26-b3-g4-client"
COPY gen.sh snmp_enum_reimpl.py mkjpg.py /lab/
ENTRYPOINT ["/bin/bash","/lab/gen.sh"]
