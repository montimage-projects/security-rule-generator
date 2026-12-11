#!/usr/bin/env python3
"""Reimplementation (not the real tool) of the reply strings of Metasploit's FTP file server
module (auxiliary/server/ftp) and its FtpServer mixin, Metasploit Framework tag 6.4.0
(commit b461f08ba3814614508938451552cffc33ac3c68):
  modules/auxiliary/server/ftp.rb            sha256 22a4ba5ff39c82dc0c48fc362dc6aa8183bccd7ed2863599ff9f471b8b5cade5
  lib/msf/core/exploit/remote/ftp_server.rb  sha256 a35dc1560873f940108ca42f05bb211345a9af3c1da92156f8ac64bd2793f5b7
https://github.com/rapid7/metasploit-framework/blob/6.4.0/modules/auxiliary/server/ftp.rb
https://github.com/rapid7/metasploit-framework/blob/6.4.0/lib/msf/core/exploit/remote/ftp_server.rb
Every reply below is copied from those files (default FTPUSER/FTPPASS unset: any login works).
Serves only the inert files under ROOT; STOR is refused exactly like the module."""
import os, socket, sys, threading
ROOT, ADDR = sys.argv[1], sys.argv[2]
PASV_PORTS = iter(range(30020, 30100))

def handle(c):
    st = {"auth": False, "data": None}
    put = lambda s: c.sendall(s.encode())
    put("220 FTP Server Ready\r\n")                                  # ftp_server.rb on_client_connect
    while True:
        data = c.recv(4096)
        if not data:
            break
        parts = data.strip().decode(errors="replace").split(None, 1)
        if not parts:
            continue
        cmd, arg = parts[0], (parts[1] if len(parts) > 1 else "")
        u = cmd.upper()
        if u == "USER":   put("331 User name okay, need password...\r\n")            # ftp.rb
        elif u == "PASS": st["auth"] = True; put("230 Login OK\r\n")                   # ftp.rb
        elif u == "QUIT": put("221 Logout\r\n"); break
        elif u == "SYST": put("215 UNIX Type: L8\r\n")
        elif u == "TYPE": put("200 Type is set\r\n")
        elif u == "CWD":  put("250 CWD command successful.\r\n")                    # ftp.rb (dir exists)
        elif u == "PWD":  put('257 "/" is current directory.\r\n')
        elif u == "SIZE":
            p = os.path.join(ROOT, os.path.basename(arg))
            put(f"213 {os.path.getsize(p)}\r\n" if os.path.isfile(p) else "550 File does not exist\r\n")
        elif u == "PASV":
            port = next(PASV_PORTS)
            ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind((ADDR, port)); ls.listen(1); st["data"] = ls
            put("227 Entering Passive Mode (%s,%d,%d)\r\n" % (ADDR.replace(".", ","), port >> 8, port & 255))
        elif u in ("RETR", "LIST"):
            if not st["auth"]:
                put("500 Access denied\r\n"); continue
            if u == "RETR":
                p = os.path.join(ROOT, os.path.basename(arg))
                if not os.path.isfile(p):
                    put("550 File does not exist\r\n"); continue
            if not st["data"]:
                put("425 Can't build data connection\r\n"); continue
            d, _ = st["data"].accept()
            if u == "RETR":
                put(f"150 Opening BINARY mode data connection for {arg}\r\n")
                d.sendall(open(p, "rb").read())
            else:
                buf = ""
                for ent in sorted(os.listdir(ROOT)):
                    buf += "-rw-r--r--   1 0      0       %d Jan  1  2000 %s\r\n" % (os.path.getsize(os.path.join(ROOT, ent)), ent)
                put("150 Opening ASCII mode data connection for /bin/ls\r\n")
                d.sendall(("total %d\r\n" % len(buf) + buf).encode())
            put("226 Transfer complete.\r\n")
            d.close(); st["data"].close(); st["data"] = None
        elif u in ("STOR", "MKD", "REM", "DEL", "RMD"):
            put("500 Access denied\r\n")
        else:
            put(f"500 '{cmd} {arg}': command not understood.\r\n")
    c.close()

s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 21)); s.listen(5)
while True:
    c, _ = s.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
