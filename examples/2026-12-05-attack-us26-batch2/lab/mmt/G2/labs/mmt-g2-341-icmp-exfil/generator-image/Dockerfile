# hping3, iputils-ping, busybox and scapy (Debian 12 packages).
FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends hping3 iputils-ping busybox python3-scapy && rm -rf /var/lib/apt/lists/*
COPY winping.py /usr/local/bin/winping.py
