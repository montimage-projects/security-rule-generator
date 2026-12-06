#!/usr/bin/env python3
# UDP sink on the victim's ports 80 and 19 so flooded datagrams are delivered (not ICMP-unreachable).
import socket, threading
def serve(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    while True:
        try: s.recvfrom(4096)
        except OSError: break
for p in (80, 19):
    threading.Thread(target=serve, args=(p,), daemon=True).start()
import time
while True: time.sleep(3600)
