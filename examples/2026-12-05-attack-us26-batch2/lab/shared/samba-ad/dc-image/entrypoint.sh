#!/bin/bash
# Provision a fresh Samba AD DC for the synthetic realm LAB.TEST, then run it in the
# foreground. Deterministic: the compose file pins this container's hostname (dc) and
# address (203.0.113.10), so provisioning is reproducible and needs no network.
set -e
REALM=LAB.TEST
DOMAIN=LAB
DC_IP=203.0.113.10
ADMINPASS='Passw0rd!Lab123'

# Make the FQDN resolvable to ourselves for Kerberos/SMB self-reference.
grep -q 'dc.lab.test' /etc/hosts || echo "${DC_IP} dc.lab.test dc" >> /etc/hosts

if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  rm -f /etc/samba/smb.conf
  samba-tool domain provision \
    --use-rfc2307 \
    --option="posix:eadb=/var/lib/samba/eadb.tdb" \
    --option="ldap server require strong auth=no" \
    --realm="${REALM}" \
    --domain="${DOMAIN}" \
    --server-role=dc \
    --dns-backend=SAMBA_INTERNAL \
    --adminpass="${ADMINPASS}" \
    --host-name=dc \
    --host-ip="${DC_IP}" \
    --option="dns forwarder=" \
    --option="interfaces=lo eth0" \
    --option="bind interfaces only=no"
  cp -f /var/lib/samba/private/krb5.conf /etc/krb5.conf
  # Allow cleartext LDAP simple bind so the trust-discovery search filter is visible on the wire
  # (Samba AD DC otherwise rejects simple bind without transport encryption).
  grep -q 'ldap server require strong auth' /etc/samba/smb.conf || \
    sed -i 's/^\[global\]/[global]\n\tldap server require strong auth = no\n\tserver smb encrypt = off\n\tsmb encrypt = off/' /etc/samba/smb.conf
  # Admin password never expires; add a throwaway lab user and a trusted-domain object so
  # (objectClass=trustedDomain) LDAP queries return a result.
  samba-tool user setexpiry Administrator --noexpiry || true
  samba-tool user create labuser 'LabUser#2026' --given-name=Lab --surname=User || true
  samba-tool user setexpiry labuser --noexpiry || true
  # NOTE: a (objectClass=trustedDomain) object is intentionally NOT added: a hand-built one with a
  # null securityIdentifier crashes winbindd on an AD DC. The trust-discovery LDAP SEARCH request is
  # the detection marker regardless of whether it returns a result.
fi

echo "[entrypoint] starting samba for ${REALM} at ${DC_IP}"
exec samba --interactive --debug-stdout --debuglevel=1
