# Domain client: version-pinned impacket 0.12.0 (released 2024-05, matching the US26
# 2024-01..2026-05 window) plus smbclient, ldap-utils (ldapsearch) and krb5-user (kinit),
# on a digest-pinned Debian 12 base. Build has network; the running lab has none.
FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      python3 python3-pip python3-venv \
      smbclient ldap-utils krb5-user libsasl2-modules-gssapi-mit \
      samba-common-bin python3-samba ca-certificates \
 && rm -rf /var/lib/apt/lists/*
# impacket 0.12.0 in an isolated venv (CLAUDE.md: isolate Python deps).
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir impacket==0.12.0
ENV PATH="/opt/venv/bin:${PATH}"
LABEL org.opencontainers.image.source="https://github.com/fortra/impacket" \
      org.opencontainers.image.version="impacket_0_12_0"
COPY krb5.conf /etc/krb5.conf
COPY run.sh /lab/run.sh
COPY dcshadow.ldif /lab/dcshadow.ldif
COPY drsuapi_dcshadow.py /lab/drsuapi_dcshadow.py
COPY winreg_modify.py /lab/winreg_modify.py
COPY drsuapi_nopriv.py /lab/drsuapi_nopriv.py
COPY drsuapi_getncchanges.py /lab/drsuapi_getncchanges.py
RUN chmod 0755 /lab/run.sh
ENTRYPOINT ["/bin/bash","/lab/run.sh"]
