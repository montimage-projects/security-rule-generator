"""Emulation of the Ares C2 server's agent API (sweetsoftware/Ares master, server/api/__init__.py and server/ares.py):
POST /api/<agent_id>/hello returns the oldest pending command (or an empty body), /report and /upload store output;
every response carries "Server: Ares" (ares.py after_request). HTTP/1.0 like the Werkzeug 0.12 dev server
("./ares.py runserver -h 0.0.0.0 -p 8080 --threaded"). Commands queued for the lab: "screenshot" on the 4th hello,
"uname -a" on the 7th. Nothing is executed. With MODE=benign it is a plain REST API that sends "Server: nginx".
Usage: ares_server.py <port>
"""
import os, sys, re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
MODE = os.environ.get("MODE", "attack")
hellos = {"n": 0}
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    def version_string(self):
        return "Ares" if MODE == "attack" else "nginx"
    def reply(self, body=b"", ctype="text/html; charset=utf-8"):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); self.rfile.read(n)
        if MODE == "attack" and re.match(r"^/api/[^/]+/hello$", self.path):
            hellos["n"] += 1
            self.reply({4: b"screenshot", 7: b"uname -a"}.get(hellos["n"], b""))
        elif MODE == "attack":
            self.reply(b"")
        else:
            self.reply(b'{"ok": true}', "application/json")
    def do_GET(self):
        self.reply(b'{"items": [1, 2, 3]}', "application/json")
    def log_message(self, *a):
        pass
ThreadingHTTPServer(("", int(sys.argv[1])), H).serve_forever()
