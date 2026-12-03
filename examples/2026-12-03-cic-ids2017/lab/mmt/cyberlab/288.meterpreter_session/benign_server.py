#!/usr/bin/env python3
"""Benign server side of mission 288 (mode benign).
4444: length-prefixed file echo service: the first byte says the length's byte order ('<' or '>'), then a 4-byte
      length and the file; the file is stored and sent back with the same length prefix (an update/sync protocol).
8080: HTTP/1.1 file server for the stored files (application/octet-stream, or text/x-python for .py).
23:   a Windows telnet server: welcome banner, then the cmd.exe banner sent from the server side.
"""
import socket, struct, threading, time

FILES = {}
NAMES = ["t32.exe", "t64.exe", "python3.12", "decoder.py"]


def recvn(c, n):
    b = b""
    while len(b) < n:
        d = c.recv(min(65536, n - len(b)))
        if not d:
            break
        b += d
    return b


def listener(port, fn):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", port))
    ls.listen(5)
    while True:
        c, _ = ls.accept()
        threading.Thread(target=fn, args=(c,), daemon=True).start()


def echo(c):
    e = recvn(c, 1).decode()
    n = struct.unpack(e + "I", recvn(c, 4))[0]
    data = recvn(c, n)
    FILES[NAMES[len(FILES) % len(NAMES)]] = data
    c.sendall(struct.pack(e + "I", len(data)))
    c.sendall(data)
    c.close()


def http(c):
    req = c.recv(4096).decode(errors="replace")
    name = req.split(" ")[1].lstrip("/") if " " in req else ""
    data = FILES.get(name, b"")
    ctype = "text/x-python" if name.endswith(".py") else "application/octet-stream"
    c.sendall(("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (ctype, len(data))).encode())
    c.sendall(data)
    c.close()


def telnet(c):
    c.sendall(b"Welcome to Microsoft Telnet Service \r\n\r\nlogin: ")
    time.sleep(0.5)
    c.sendall(b"\r\nMicrosoft Windows [Version 6.0.6002]\r\nCopyright (c) 2006 Microsoft Corporation.  All rights reserved.\r\n\r\nC:\\Users\\admin>")
    time.sleep(3)
    c.close()


threading.Thread(target=listener, args=(4444, echo), daemon=True).start()
threading.Thread(target=listener, args=(23, telnet), daemon=True).start()
listener(8080, http)
