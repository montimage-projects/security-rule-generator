# Caldera Sandcat agent reimplementation (stdlib + curl) on a digest-pinned Debian 12 base.
FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends python3 curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
LABEL org.opencontainers.image.source="https://github.com/mitre/sandcat" \
      org.opencontainers.image.version="sandcat_http_contact_1a68819"
COPY run.sh /lab/run.sh
COPY sandcat_agent.py /lab/sandcat_agent.py
RUN chmod 0755 /lab/run.sh
ENTRYPOINT ["/bin/bash","/lab/run.sh"]
