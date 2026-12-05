FROM alpine:3.22
RUN apk add --no-cache samba samba-server
COPY smb.conf /etc/samba/smb.conf
COPY start.sh /srv/start.sh
