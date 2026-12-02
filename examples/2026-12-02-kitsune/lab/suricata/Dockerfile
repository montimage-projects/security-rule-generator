# Lab image for the Kitsune Suricata rule tests (lg-remote, Linux only, isolated Docker network).
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap hping3 tcpdump openssl python3 python3-scapy busybox iproute2 netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*
