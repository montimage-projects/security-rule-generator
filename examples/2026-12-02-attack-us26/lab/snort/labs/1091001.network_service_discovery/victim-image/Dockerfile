FROM debian:12-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends netbase openbsd-inetd rsh-redone-server python3 \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /srv/www && echo '<html><body>lab host</body></html>' > /srv/www/index.html \
 && grep -q in.rshd /etc/inetd.conf || echo 'shell stream tcp nowait root /usr/sbin/tcpd /usr/sbin/in.rshd' >> /etc/inetd.conf
WORKDIR /srv/www
CMD ["sh", "-c", "/usr/sbin/inetd /etc/inetd.conf; exec python3 -m http.server 80"]
