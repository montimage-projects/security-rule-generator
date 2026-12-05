#!/usr/bin/env python3
"""Two users logging in by hand: a typo, then the right password; page views in between."""
import time, urllib.request, urllib.parse
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0"
def req(path, data=None):
    r = urllib.request.Request("http://victim" + path, data=data, headers={"User-Agent": UA})
    try: urllib.request.urlopen(r).read()
    except Exception as e: pass
for user, tries in (("alice", ["Summer2026", "Summer2026!"]), ("admin", ["letmeun", "letmein"])):
    req("/"); req("/login"); time.sleep(2)
    for p in tries:
        req("/login", urllib.parse.urlencode({"user": user, "pass": p}).encode()); time.sleep(3)
    for page in ("/home", "/reports", "/settings"):
        req(page); time.sleep(1)
print("benign done")
