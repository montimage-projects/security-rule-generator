# GNU Wget from the pinned Debian 12 base (the same digest as cyberlab's ftp-bruteforce victim): installed at build time,
# the lab network has no route out at run time.
FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends wget \
    && rm -rf /var/lib/apt/lists/*
