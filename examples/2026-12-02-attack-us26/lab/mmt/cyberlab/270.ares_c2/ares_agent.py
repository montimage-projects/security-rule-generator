"""Emulation of the Ares agent's network behaviour (sweetsoftware/Ares master, agent/agent.py, Dec 2017), on the same
python-requests version Ares pins (2.18.4). Kept from the source: uid = <user>_<uuid.getnode()>, POST <server>/api/<uid>/hello
with JSON platform/hostname/username every HELLO_INTERVAL (builder default 1 s) when idle and 0.5 s when active,
send_output() as POST /api/<uid>/report with form field "output", screenshot as POST /api/<uid>/upload with multipart
field "uploaded" holding a .png. Removed for safety: command execution, persistence, real screenshots (the uploaded
PNG is a generated 1x1 image) and the self-destruct logic; a non-built-in command gets canned output.
Usage: ares_agent.py <server> <seconds>
"""
import getpass, os, platform, socket, struct, sys, tempfile, time, uuid, zlib
import requests
SERVER, RUN = sys.argv[1], float(sys.argv[2])
HELLO_INTERVAL = 1
uid = getpass.getuser() + "_" + str(uuid.getnode())
def png():
    def chunk(t, d): return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00")) + chunk(b"IEND", b"")
def send_output(out):
    requests.post(SERVER + "/api/" + uid + "/report", data={"output": out + "\n\n"})
def upload(path):
    send_output("[*] Uploading %s..." % path)
    requests.post(SERVER + "/api/" + uid + "/upload", files={"uploaded": open(path, "rb")})
stop, idle, last = time.time() + RUN, True, time.time()
while time.time() < stop:
    todo = requests.post(SERVER + "/api/" + uid + "/hello",
                         json={"platform": platform.system() + " " + platform.release(), "hostname": socket.gethostname(), "username": getpass.getuser()}).text
    if todo:
        idle, last = False, time.time()
        send_output("$ " + todo)
        if todo == "screenshot":
            f = tempfile.NamedTemporaryFile(suffix=".png", delete=False); f.write(png()); f.close()
            upload(f.name); os.unlink(f.name)
        else:
            send_output("Linux lab 6.8.0 x86_64 GNU/Linux (canned output, nothing executed)")
    else:
        if not idle and time.time() - last > 5:
            idle = True
        time.sleep(HELLO_INTERVAL if idle else 0.5)
print("ares agent emulation done, uid", uid)
