# attack-us26/snort2:2.9 -- Snort 2.9.20 (Debian/Ubuntu package 2.9.20-0+deb11u1ubuntu1)
# Build: docker build -t attack-us26/snort2:2.9 -f snort2.Dockerfile .
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends snort && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["snort"]
