#!/usr/bin/env python3
"""Normal client on the LAN: page loads from three internal web servers (keep-alive, several requests each),
three failed connections to a closed port on one server (a service that is down), two pings."""
import socket, subprocess, sys, time
net24, first = sys.argv[1], sys.argv[2]
servers = [first, net24 + ".100", net24 + ".101"]
for rnd in range(3):
    for h in servers:
        for _ in range(3):
            try:
                s = socket.create_connection((h, 80), 3)
                s.sendall(("GET /index.html HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % h).encode())
                s.recv(4096)
                s.close()
            except OSError as e:
                print("http", h, e)
        time.sleep(0.5)
    time.sleep(2)
for _ in range(3):
    try:
        socket.create_connection((servers[1], 8080), 3).close()
    except OSError as e:
        print("closed port", e)
    time.sleep(1)
for h in servers[:2]:
    subprocess.run(["ping", "-c", "2", h])
print("done benign")
