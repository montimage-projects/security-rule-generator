FROM debian:12-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends netbase nmap rsh-redone-client python3 \
 && rm -rf /var/lib/apt/lists/*
