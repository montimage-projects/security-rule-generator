"""HTTP lab client: send each request of a JSON-lines file, one TCP connection per request.

Usage: client.py <host> <requests.jsonl>
Each line: {"name": "...", "method": "GET", "path": "/", "headers": {"K": "V"}, "body": "...", "port": 80}
"port" defaults to $HTTP_PORT (80). Standard library only (the lab network is internal).
Exits 1 when the file is missing or a line is not valid JSON, 2 when no request got a response.
"""
import http.client
import json
import os
import sys
import time

host, path = sys.argv[1], sys.argv[2]
default_port = int(os.environ.get("HTTP_PORT", "80"))
gap = float(os.environ.get("GAP", "0.2"))
time.sleep(2)  # let tcpdump start
try:
    lines = [l for l in open(path, encoding="utf-8") if l.strip() and not l.startswith("#")]
except OSError as e:
    sys.exit(f"Error: cannot read {path}: {e}.")
ok = 0
for n, line in enumerate(lines, 1):
    try:
        r = json.loads(line)
    except json.JSONDecodeError as e:
        sys.exit(f"Error: {path} line {n} is not JSON ({e}).")
    body = r.get("body")
    port = int(r.get("port", default_port))
    c = http.client.HTTPConnection(host, port, timeout=5)
    try:
        c.putrequest(r.get("method", "GET"), r.get("path", "/"), skip_host=True, skip_accept_encoding=True)
        hdrs = {"Host": f"{host}:{port}" if port != 80 else host, **r.get("headers", {})}
        data = body.encode() if body else None
        if data is not None:
            hdrs.setdefault("Content-Length", str(len(data)))
        for k, v in hdrs.items():
            c.putheader(k, v)
        c.endheaders(data)
        resp = c.getresponse()
        resp.read()
        ok += 1
        print(f"{r.get('name', n)}: {resp.status}")
    except OSError as e:
        print(f"{r.get('name', n)}: no response ({e})")
    finally:
        c.close()
    time.sleep(gap)
if ok == 0:
    sys.exit("Error: no request got a response; is the victim up?")
