# dnsmasq victim/reflector for suricata-G1 DHCP-starvation and DNS-reflection labs.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends dnsmasq iproute2 \
 && rm -rf /var/lib/apt/lists/*
