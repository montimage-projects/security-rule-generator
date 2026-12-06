# Generator image for suricata-G1 DoS labs: real attack tools at pinned versions/commits.
# Built by docker compose (the build has network access; the running lab has none).
FROM golang@sha256:3d699e4d15d0f8f13c9195c0632a16702b8cbdece2955af1c23b37ae5d55a253 AS hulkgo
# grafov/hulk (Go port of HULK) pinned commit ed2b11c1530e03fb872c008fa669a56d767be474
RUN mkdir -p /src && cd /src \
 && curl -sSLf -o hulk.go https://raw.githubusercontent.com/grafov/hulk/ed2b11c1530e03fb872c008fa669a56d767be474/hulk.go \
 && curl -sSLf -o go.mod https://raw.githubusercontent.com/grafov/hulk/ed2b11c1530e03fb872c008fa669a56d767be474/go.mod \
 && CGO_ENABLED=0 go build -o /hulk-go hulk.go

FROM python:2.7.18-slim-buster AS py27
RUN pip install -q scapy==2.4.5

FROM debian:bookworm-slim
# debian 12 (bookworm) packages: hping3, nmap/nping, slowhttptest, yersinia, scapy (python3)
RUN apt-get update && apt-get install -y --no-install-recommends \
      hping3 nmap slowhttptest yersinia perl python3 python3-scapy \
      gcc libc6-dev curl ca-certificates iproute2 procps coreutils \
 && rm -rf /var/lib/apt/lists/*
# python 2.7.18 runtime (official python:2.7.18-slim-buster) for hulk.py and legacy DHCPig pig.py
COPY --from=py27 /usr/local /usr/local
COPY --from=py27 /usr/lib/aarch64-linux-gnu/libssl.so.1.1 /usr/lib/aarch64-linux-gnu/libcrypto.so.1.1 /usr/lib/aarch64-linux-gnu/
RUN ldconfig && python2 -c "import urllib2, hashlib, scapy.all"
RUN mkdir -p /opt/tools && cd /opt/tools \
 && curl -sSLf -o slowloris.pl https://raw.githubusercontent.com/GHubgenius/slowloris.pl/2c33f10090ca749cf5e59a24331286fbc4cc9e71/slowloris.pl \
 && curl -sSLf -o slowloris.py https://raw.githubusercontent.com/gkbrk/slowloris/890f72df2757530a7ef44ce5ed1d026bc9ba318c/slowloris.py \
 && curl -sSLf -o goldeneye.py https://raw.githubusercontent.com/jseidl/GoldenEye/792862f5c8cb98f9ffcb9fab245e2c663e3a1026/goldeneye.py \
 && curl -sSLf -o hulk.py https://raw.githubusercontent.com/grafov/hulk/ed2b11c1530e03fb872c008fa669a56d767be474/hulk.py \
 && curl -sSLf -o dnsdrdos.c https://raw.githubusercontent.com/Seabreg/dnsdrdos/32390a199e2c6ea693db2b9c200815728af4c97b/dnsdrdos.c \
 && curl -sSLf -o pig.py https://raw.githubusercontent.com/kamorin/DHCPig/ca83d8be6ad5db5f4b2e71dedba00fee28b94511/pig.py \
 && gcc -O2 -w -o dnsdrdos dnsdrdos.c \
 && sha256sum * > /opt/tools/SHA256SUMS
COPY --from=hulkgo /hulk-go /opt/tools/hulk-go
