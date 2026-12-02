"""Benign HTTP traffic for the flood rules: browser-like page loads (keep-alive, 6 parallel connections),
and one large upload sent in full-size segments. Standard library only. Usage: benign_web.py <host> [upload_kb]
"""
import http.client, sys, threading, time
host = sys.argv[1]; up_kb = int(sys.argv[2]) if len(sys.argv) > 2 else 300
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0"
H = {"User-Agent": UA, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "Accept-Language": "en-US,en;q=0.5", "Connection": "keep-alive"}
def fetch(paths):
    c = http.client.HTTPConnection(host, 80, timeout=5)
    for p in paths:
        c.request("GET", p, headers=H); c.getresponse().read()
    c.close()
for load in range(6):
    fetch(["/index.html"])
    assets = ["/static/asset%02d.js" % i for i in range(30)]
    ts = [threading.Thread(target=fetch, args=(assets[i::6],)) for i in range(6)]
    [t.start() for t in ts]; [t.join() for t in ts]
    print("page load", load + 1, "ok (31 requests)")
    time.sleep(0.8)
c = http.client.HTTPConnection(host, 80, timeout=10)
c.request("POST", "/upload", body=b"x" * (up_kb * 1024), headers={**H, "Content-Type": "application/octet-stream"})
print("upload", c.getresponse().status, up_kb, "KB"); c.close()
