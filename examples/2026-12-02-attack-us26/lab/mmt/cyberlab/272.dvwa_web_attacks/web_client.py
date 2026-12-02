"""HTTP lab client for the DVWA-shaped requests: one TCP connection per request, browser (Selenium Firefox) headers,
DVWA session cookie. Usage: web_client.py <host> <requests.jsonl>
Each line: {"name": "...", "method": "GET", "path": "/", "body": "a=b" (form-encoded), "delay": 0.2}
Standard library only (the lab network is internal). Exits 2 when no request got a response.
"""
import http.client, json, sys, time
host, path = sys.argv[1], sys.argv[2]
H = {"Host": "dvwa.invalid", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:57.0) Gecko/20100101 Firefox/57.0",
     "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "Accept-Language": "en-US,en;q=0.5",
     "Cookie": "PHPSESSID=0a1b2c3d4e5f60718293a4b5c6d7e8f9; security=low", "Connection": "close"}
time.sleep(2)
lines = [l for l in open(path, encoding="utf-8") if l.strip() and not l.startswith("#")]
ok = 0
for n, line in enumerate(lines, 1):
    r = json.loads(line)
    body = r.get("body")
    hdr = dict(H, Referer="http://dvwa.invalid" + r.get("path", "/").split("?")[0])
    if body is not None:
        hdr["Content-Type"] = "application/x-www-form-urlencoded"
    c = http.client.HTTPConnection(host, 80, timeout=5)
    try:
        c.request(r.get("method", "GET"), r.get("path", "/"), body=body.encode() if body is not None else None, headers=hdr)
        st = c.getresponse().status; ok += 1
        print("%s: %d" % (r.get("name", n), st))
    except OSError as e:
        print("%s: no response (%s)" % (r.get("name", n), e))
    finally:
        c.close()
    time.sleep(r.get("delay", 0.2))
if ok == 0:
    sys.exit("Error: no request got a response; is the victim up?")
