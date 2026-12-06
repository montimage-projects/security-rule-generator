#!/usr/bin/env python3
"""Lab login application: GET/POST /login (form, fails with 'Login failed'), /admin/ (HTTP Basic), static pages."""
import base64, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
GOOD = ("admin", "letmein")
FORM = b"<html><body><form method=post action=/login><input name=user><input type=password name=pass><input type=submit></form></body></html>"
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _send(self, code, body, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(body)))
        for k, v in extra: self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path.startswith("/admin"):
            a = self.headers.get("Authorization", "")
            ok = a.startswith("Basic ") and base64.b64decode(a[6:]).decode(errors="replace") == "%s:%s" % GOOD
            return self._send(200, b"welcome admin") if ok else self._send(401, b"auth required", [("WWW-Authenticate", 'Basic realm="lab"')])
        if self.path.startswith("/login"): return self._send(200, FORM)
        return self._send(200, b"<html><body>page %s</body></html>" % self.path.encode())
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0")); q = parse_qs(self.rfile.read(n).decode(errors="replace"))
        u, p = q.get("user", [""])[0], q.get("pass", [""])[0]
        time.sleep(0.05)
        if (u, p) == GOOD: return self._send(302, b"", [("Location", "/home")])
        return self._send(200, b"<html><body>Login failed</body></html>")
    def log_message(self, *a): pass
ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()
