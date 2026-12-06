# Forced-authentication capture servers: impacket 0.12.0 smbserver (fixed or random NTLM challenge,
# Responder/ntlmrelayx-style) for the attack modes, and a real Samba smbd file server for the benign
# mode. Digest-pinned Debian 12 base; impacket pinned to 0.12.0 (US26 era). Synthetic throwaway creds.
FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      python3 python3-pip python3-venv samba smbclient ca-certificates iproute2 \
 && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir impacket==0.12.0
ENV PATH="/opt/venv/bin:${PATH}"
LABEL org.opencontainers.image.source="https://github.com/fortra/impacket" \
      org.opencontainers.image.version="impacket_0_12_0"
COPY smbcap.py /lab/smbcap.py
COPY smb.conf /etc/samba/smb.conf
COPY entrypoint.sh /entrypoint.sh
RUN mkdir -p /srv/public && echo 'lab public file' > /srv/public/readme.txt \
 && useradd -M -s /usr/sbin/nologin labuser 2>/dev/null; (echo 'Passw0rd!Lab123'; echo 'Passw0rd!Lab123') | smbpasswd -s -a labuser 2>/dev/null; chmod 0755 /entrypoint.sh
EXPOSE 139 445
ENTRYPOINT ["/entrypoint.sh"]
