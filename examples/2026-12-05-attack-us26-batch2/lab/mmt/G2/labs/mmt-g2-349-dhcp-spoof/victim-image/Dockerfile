# Legitimate DHCP server: dnsmasq (Debian 12 package).
FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends dnsmasq && rm -rf /var/lib/apt/lists/*
