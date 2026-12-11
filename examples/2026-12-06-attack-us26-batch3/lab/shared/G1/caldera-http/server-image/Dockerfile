# Caldera-stub HTTP C2 server (reimplementation; stdlib only) on a digest-pinned Debian 12 base.
FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
LABEL org.opencontainers.image.source="https://github.com/mitre/sandcat" \
      org.opencontainers.image.description="Caldera HTTP /beacon contract reimplementation (api.go @1a68819)"
COPY c2server.py /c2server.py
EXPOSE 8888
ENTRYPOINT ["python3","-u","/c2server.py"]
