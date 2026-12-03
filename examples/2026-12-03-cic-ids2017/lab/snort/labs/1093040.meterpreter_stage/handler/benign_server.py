"""Benign look-alikes for the stage rules (lab only).
4444: a file service that answers each connection with a 4-byte little-endian length and a benign Windows PE (pip's t32.exe)
4445: a job service that answers with a 4-byte big-endian length and base64(zlib(benign Python source))
8080: plain HTTP server offering the benign PE w32.exe as a download
"""
import base64, socketserver, struct, threading, zlib, http.server, functools

PE = open("/srv/benign/t32.exe", "rb").read()
# a ~20 kB job script with varied content, zlib default level (78 9C -> "eJ"), base64: a long blob like the stage
JOB = "".join("record_%d = {'host': 'ws%03d.lab.invalid', 'cpu': %d, 'disk': %d, 'tags': %r}\n" % (i, i % 250, (i * 37) % 100, (i * 91) % 1000, ['a%d' % (i * 7 % 13), 'b%d' % (i * 11 % 17)]) for i in range(600))
PYJOB = base64.b64encode(zlib.compress(JOB.encode()))

class PEHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(struct.pack("<I", len(PE)) + PE)

class JobHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(struct.pack(">I", len(PYJOB)) + PYJOB)

class T(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

for port, h in ((4444, PEHandler), (4445, JobHandler)):
    threading.Thread(target=T(("0.0.0.0", port), h).serve_forever, daemon=True).start()
H = functools.partial(http.server.SimpleHTTPRequestHandler, directory="/srv/benign")
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
