# dnscat2 client (C) built from the same pinned commit; dig for the benign trace.
FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
ADD --checksum=sha256:6cd434471312a00999014fb5f1f52465b1414669baef2436896189798617f91d https://github.com/iagox86/dnscat2/archive/42f8d783488836c0e24ff25571684170be0a0cc2.tar.gz /src/dnscat2.tar.gz
LABEL org.opencontainers.image.revision="42f8d783488836c0e24ff25571684170be0a0cc2" org.opencontainers.image.source="https://github.com/iagox86/dnscat2"
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends build-essential dnsutils && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /opt/dnscat2 && tar -xzf /src/dnscat2.tar.gz -C /opt/dnscat2 --strip-components=1 \
    && make -C /opt/dnscat2/client && cp /opt/dnscat2/client/dnscat /usr/local/bin/dnscat
