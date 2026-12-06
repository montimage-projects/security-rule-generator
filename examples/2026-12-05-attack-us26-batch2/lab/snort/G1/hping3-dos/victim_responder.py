#!/usr/bin/env python3
"""Lab victim for the hping3 DoS lab: answers the services the attacker floods so
the capture shows a realistic exchange. Stdlib only. Runs until the lab is torn down."""
import socket, threading, sys

def tcp80():
    s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.bind(("0.0.0.0",80)); s.listen(128)
    while True:
        try:
            c,_=s.accept()
            try:
                c.recv(1024)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            finally:
                c.close()
        except OSError:
            pass

def udp_chargen():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    s.bind(("0.0.0.0",19))
    pattern=("".join(chr(i) for i in range(33,127))*2).encode()
    while True:
        try:
            data,addr=s.recvfrom(2048)
            # chargen: answer with a line of printable characters (RFC 864)
            s.sendto(pattern[:74]+b"\r\n",addr)
        except OSError:
            pass

def udp_dns():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    s.bind(("0.0.0.0",53))
    while True:
        try:
            data,addr=s.recvfrom(2048)
            s.sendto(b"\x00"*20,addr)
        except OSError:
            pass

for fn in (tcp80,udp_chargen,udp_dns):
    threading.Thread(target=fn,daemon=True).start()
sys.stderr.write("victim up\n"); sys.stderr.flush()
threading.Event().wait()
