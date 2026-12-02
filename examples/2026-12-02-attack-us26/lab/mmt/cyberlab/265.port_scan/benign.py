"""Benign traffic for the port-scan rules: browser-like page loads to port 80 and UDP queries to one port.
Standard library only. Usage: benign.py <host>
"""
import socket, sys, threading, time, http.client, random
host = sys.argv[1]
def fetch(paths):
    c = http.client.HTTPConnection(host, 80, timeout=5)
    for p in paths:
        c.request("GET", p, headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0", "Accept": "*/*"})
        c.getresponse().read()
    c.close()
for load in range(5):
    fetch(["/"])
    assets = ["/static/%d.css" % i for i in range(12)]
    ts = [threading.Thread(target=fetch, args=(assets[i::6],)) for i in range(6)]
    [t.start() for t in ts]; [t.join() for t in ts]
    print("page load", load + 1, "ok")
    time.sleep(1)
for i in range(40):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("", random.randint(20000, 60000)))
    s.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x07invalid\x00\x00\x01\x00\x01", (host, 53))
    s.close()
    time.sleep(0.1)
print("udp queries 40 sent")
