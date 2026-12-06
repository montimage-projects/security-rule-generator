#!/bin/sh
mkdir -p /run/openldap /var/lib/openldap/lab
slapadd -f /etc/openldap/slapd.conf -l /srv/base.ldif
exec slapd -d 0 -f /etc/openldap/slapd.conf -h ldap:///
