# G1 shared attacker image: real DoS tools from Debian 12 (bookworm) packages, plus pinned
# upstream sources copied in from ./src (their sha256 is recorded in each trace's provenance).
# The build has network; the running lab has none. Debian 12 is current stable (live security pool);
# python2-only tools (original HULK) are run via a source-faithful py3 port, labelled as such.
FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      hping3 nmap yersinia slowhttptest perl libio-socket-ssl-perl python3 python3-scapy \
      gcc libc6-dev dnsutils iproute2 curl ca-certificates procps coreutils \
 && rm -rf /var/lib/apt/lists/* \
 && dpkg-query -W hping3 nmap yersinia slowhttptest perl python3 > /opt/tool-versions.txt
COPY src/ /opt/tools/
RUN gcc -Wall -o /usr/local/bin/dnsdrdos /opt/tools/dnsdrdos.c
