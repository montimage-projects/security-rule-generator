# DHCPig legacy pig.py at the last commit before the 2026 rewrite (tag legacy-final), with scapy 2.5.0.
FROM python:3.12-slim@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159
ADD --checksum=sha256:89e92a2650574f5c42d0f4cf4187f6c2a4e964bab561255ee5d382ce3a0b1b09 https://github.com/kamorin/DHCPig/archive/ca83d8be6ad5db5f4b2e71dedba00fee28b94511.tar.gz /src/dhcpig.tar.gz
LABEL org.opencontainers.image.revision="ca83d8be6ad5db5f4b2e71dedba00fee28b94511" org.opencontainers.image.source="https://github.com/kamorin/DHCPig"
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libpcap0.8 && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir scapy==2.5.0 && mkdir -p /opt/dhcpig && tar -xzf /src/dhcpig.tar.gz -C /opt/dhcpig --strip-components=1
