# A LAN client/server: web server on 80 and 8080, everything else closed
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
RUN mkdir -p /srv/www && echo '<html><head><title>intranet</title></head><body>lab host</body></html>' > /srv/www/index.html \
 && for i in 1 2 3 4 5 6; do echo "asset $i" > /srv/www/a$i.css; done
WORKDIR /srv/www
CMD ["sh", "-c", "python3 -m http.server 8080 & exec python3 -m http.server 80"]
