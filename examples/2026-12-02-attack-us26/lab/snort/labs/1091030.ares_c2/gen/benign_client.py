#!/usr/bin/env python2
"""Benign worker polling a job-queue API (near misses for the Ares rules: /api/pop, /api/report, /api/upload)."""
import requests, time, socket
B = "http://victim:8080"
for i in range(30):
    try:
        requests.get(B + "/api/status", timeout=2); break
    except Exception:
        time.sleep(1)
s = requests.Session()
s.get(B + "/", headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0", "Accept-Language": "en-US"})
for i in range(8):
    s.get(B + "/api/pop", params={"queue": "builds", "worker": "build-01"})
    s.post(B + "/api/report", json={"job": i, "output": "build %d ok" % i, "worker": "build-01"})
    time.sleep(1)
s.post(B + "/api/upload", files={"file": ("build.log", "compile ok\n" * 20)}, data={"job": "7"})
s.post(B + "/api/v1/agents/build-01/hello", json={"version": "1.4", "os": "Linux"})
print("benign done")
