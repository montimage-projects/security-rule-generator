FROM alpine:3.22
RUN apk add --no-cache openldap openldap-back-mdb openldap-clients
COPY slapd.conf /etc/openldap/slapd.conf
COPY base.ldif /srv/base.ldif
COPY start.sh /srv/start.sh
