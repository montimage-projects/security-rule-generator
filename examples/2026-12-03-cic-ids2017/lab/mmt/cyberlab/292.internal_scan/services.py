#!/usr/bin/env python3
"""Open services on every address of the clients container: SSH-like, HTTP, RPC, NetBIOS, SMB and RDP ports.
HTTP answers a small page; the others accept, send nothing and close after a while."""
import socket, threading

def http(c):
    try:
        c.recv(2048)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 22\r\nConnection: close\r\n\r\n<html>intranet</html>\n")
    finally:
        c.close()

def idle(c):
    c.settimeout(3)
    try:
        c.recv(2048)
    except OSError:
        pass
    c.close()

def serve(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(64)
    while True:
        c, _ = s.accept()
        threading.Thread(target=http if port == 80 else idle, args=(c,), daemon=True).start()

for p in (22, 135, 139, 445, 3389):
    threading.Thread(target=serve, args=(p,), daemon=True).start()
serve(80)
