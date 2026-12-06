# g2suri/tools:1 - shared lab image for issue #91 batch 2, Suricata writer G2.
# Every lab of lab/suricata/G2 runs its victim and generator from this image (no network at run time).
FROM ubuntu:24.04@sha256:9c7f200c07e3d4a03e7249d2c16bf66a51120fb876aa2242cf31451412543289
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      openssh-server openssh-client nmap dirb gobuster hping3 iputils-ping busybox knockd \
      openvpn openssl dnsmasq vsftpd curl ftp dnsutils python3 python3-scapy python3-dnslib \
      unbound isc-dhcp-client udhcpc nginx-light iproute2 netcat-openbsd procps ca-certificates \
      build-essential ruby ruby-dev \
    && rm -rf /var/lib/apt/lists/*
# dnscat2 (client in C, server in Ruby), pinned commit
ADD --checksum=sha256:6cd434471312a00999014fb5f1f52465b1414669baef2436896189798617f91d https://github.com/iagox86/dnscat2/archive/42f8d783488836c0e24ff25571684170be0a0cc2.tar.gz /src/dnscat2.tar.gz
RUN mkdir -p /opt/dnscat2 && tar xzf /src/dnscat2.tar.gz -C /opt/dnscat2 --strip-components=1 \
    && make -C /opt/dnscat2/client && gem install --no-document trollop salsa20 sha3 ecdsa
# dnschef, pinned commit (python3, dnslib)
ADD --checksum=sha256:d0411d5dbdb71b7b9f4f4b6bef54f3edb0e2ccd49c609adf03c2063c345ecf04 https://github.com/iphelix/dnschef/archive/a395411ae1f5c262d0b80d06a45a445f696f3243.tar.gz /src/dnschef.tar.gz
RUN mkdir -p /opt/dnschef && tar xzf /src/dnschef.tar.gz -C /opt/dnschef --strip-components=1
# DHCPig 1.6 (classic pig.py, Kali source package)
ADD --checksum=sha256:7665d10ca9547f466e848eab85f5521bb482c4fc46aee70e65723e17b71e1391 https://http.kali.org/kali/pool/main/d/dhcpig/dhcpig_1.6.orig.tar.gz /src/dhcpig.tar.gz
RUN mkdir -p /opt/dhcpig && tar xzf /src/dhcpig.tar.gz -C /opt/dhcpig --strip-components=1
LABEL org.opencontainers.image.source="https://github.com/iagox86/dnscat2 https://github.com/iphelix/dnschef https://http.kali.org/kali/pool/main/d/dhcpig/" \
      org.opencontainers.image.revision="dnscat2 42f8d78; dnschef a395411; dhcpig 1.6" \
      attack-us26-b2="g2suri"
