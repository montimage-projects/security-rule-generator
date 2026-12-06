# Samba Active Directory Domain Controller (synthetic realm LAB.TEST) built on a
# digest-pinned Ubuntu 24.04 base (Samba 4.19.x era, matching the US26 2024-01..2026-05 window).
# The AD database is provisioned at container start by entrypoint.sh (deterministic: fixed
# host-ip and hostname), so the image carries no state and needs no network at run time.
# All accounts and passwords are throwaway synthetic lab values on an internal network.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      samba samba-ad-provision samba-dsdb-modules samba-vfs-modules winbind \
      smbclient ldb-tools ldap-utils krb5-config krb5-user \
      python3-samba iproute2 ca-certificates \
 && rm -rf /var/lib/samba/private/* /etc/samba/smb.conf /var/lib/apt/lists/*
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
EXPOSE 53 88 135 139 389 445 464 3268
ENTRYPOINT ["/entrypoint.sh"]
