#!/usr/bin/env python3
"""Minimal TLS 1.2 echo server for the g3-tls-c2 lab (stdlib ssl only).
TLS 1.2 is forced so the server Certificate message stays in cleartext on the wire
(TLS 1.3 encrypts it), letting a detector read the self-signed subject/issuer without decryption.
Serves a fixed canned response; executes nothing with client input."""
import socket, ssl, sys
HOST, PORT = "0.0.0.0", 443
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.maximum_version = ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain("/lab/certs/server.crt", "/lab/certs/server.key")
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((HOST, PORT)); srv.listen(16)
print("tls server up on %d (TLS1.2, self-signed)" % PORT, flush=True)
while True:
    try:
        c, a = srv.accept()
        try:
            s = ctx.wrap_socket(c, server_side=True)
            try:
                s.recv(4096)
            except Exception:
                pass
            s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            s.close()
        except Exception as e:
            print("handshake err:", e, flush=True)
    except KeyboardInterrupt:
        break
