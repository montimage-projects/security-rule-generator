# HTTP client generator for the attack-us26-b3-g2 lab: curl (real HTTP client) on a digest-pinned
# Debian 12 base. Each mode is a few curl requests with an era-appropriate browser User-Agent.
FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates bash \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /lab
COPY run.sh /lab/run.sh
RUN chmod 0755 /lab/run.sh
LABEL org.opencontainers.image.title="attack-us26-b3-g2 http client (curl)"
ENTRYPOINT ["/bin/bash","/lab/run.sh"]
