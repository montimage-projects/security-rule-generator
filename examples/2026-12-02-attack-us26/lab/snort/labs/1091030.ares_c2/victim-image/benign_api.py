#!/usr/bin/env python2
"""Benign job-queue API for the Ares lab's benign trace (no Ares code).
Endpoints a build worker might poll: GET /, GET /api/status, GET /api/pop?queue=..&worker=..,
POST /api/report (JSON), POST /api/upload (multipart field "file")."""
import BaseHTTPServer, json

class H(BaseHTTPServer.BaseHTTPRequestHandler):
    server_version = "jobqueue/1.4"
    def _send(self, body, ctype="application/json"):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if self.path == "/":
            self._send("<html><body>job queue</body></html>", "text/html")
        else:
            self._send(json.dumps({"ok": True, "path": self.path}))
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(n)
        self._send(json.dumps({"ok": True}))
    def log_message(self, *a):
        pass

BaseHTTPServer.HTTPServer(("0.0.0.0", 8080), H).serve_forever()
