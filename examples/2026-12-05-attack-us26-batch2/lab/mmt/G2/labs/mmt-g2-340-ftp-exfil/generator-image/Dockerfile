# curl: the client Caldera's linux/sh FTP exfil ability runs (stockpile d754878c).
FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends curl tar gzip ca-certificates \
    && rm -rf /var/lib/apt/lists/*
