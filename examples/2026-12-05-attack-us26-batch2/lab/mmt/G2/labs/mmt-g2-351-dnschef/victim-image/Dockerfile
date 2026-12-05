# The DNS server side: dnschef at a pinned commit (attack) and dnsmasq (benign, lookalike), on pinned python:3.12-slim.
FROM python:3.12-slim@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159
ADD --checksum=sha256:d0411d5dbdb71b7b9f4f4b6bef54f3edb0e2ccd49c609adf03c2063c345ecf04 https://github.com/iphelix/dnschef/archive/a395411ae1f5c262d0b80d06a45a445f696f3243.tar.gz /src/dnschef.tar.gz
LABEL org.opencontainers.image.revision="a395411ae1f5c262d0b80d06a45a445f696f3243" org.opencontainers.image.source="https://github.com/iphelix/dnschef"
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends dnsmasq && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir dnslib==0.9.25 && mkdir -p /opt/dnschef && tar -xzf /src/dnschef.tar.gz -C /opt/dnschef --strip-components=1
