# Forced-auth client: smbclient (SMB2 and SMB1/NT1) authenticating with a throwaway credential to the
# capture server, plus a benign session to the Samba file server. Digest-pinned Debian 12 base.
FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends smbclient ca-certificates iproute2 \
 && rm -rf /var/lib/apt/lists/*
COPY run.sh /lab/run.sh
RUN chmod 0755 /lab/run.sh
ENTRYPOINT ["/bin/bash","/lab/run.sh"]
