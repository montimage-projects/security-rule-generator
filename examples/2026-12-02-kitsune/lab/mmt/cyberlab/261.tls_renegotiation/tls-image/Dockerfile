FROM alpine:3.20
RUN apk add --no-cache openssl && mkdir /tls && \
    openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=camera.lab -days 30 -keyout /tls/key.pem -out /tls/cert.pem

