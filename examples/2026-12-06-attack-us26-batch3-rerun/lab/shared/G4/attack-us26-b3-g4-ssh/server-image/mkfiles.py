#!/usr/bin/env python3
"""Write the lab's inert files (deterministic). Nothing here is executable code."""
import os, hashlib
def w(p, b, mode=0o644):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "wb").write(b); os.chmod(p, mode)
# Inert "tool": DOS MZ magic, e_lfanew = 0, then an ASCII label. No PE header, no code.
stub = b"MZ" + b"\x00" * 58 + b"\x00\x00\x00\x00" + b"LAB-INERT-STUB: not an executable, issue #91 G4 lab\n"
w("/srv/msfftp/tool.exe", stub)                 # served by the Metasploit FTP server reimplementation
w("/srv/msfftp/readme.txt", b"lab c2 ftp root\n")
w("/home/ftpuser/files/report-2025-q1.txt", b"Quarterly report (lab text, benign).\n" * 40)
w("/home/ftpuser/files/tool.exe", stub)
# Inert "OS image" for the TFTP labs: a text header then deterministic filler bytes.
def filler(n, seed):
    out = b""; h = seed
    while len(out) < n:
        h = hashlib.sha256(h).digest(); out += h
    return out[:n]
img = b"LAB-INERT-OS-IMAGE v15.2(7)E6 lab build MODIFIED by rogue TFTP server - not a real firmware\n"
w("/srv/tftp/c2960x-universalk9-mz.152-7.E6.bin", img + filler(48*1024, b"rogue"))
w("/srv/tftp/startup-config.txt", b"! lab switch startup-config (benign)\nhostname lab-sw1\ninterface Vlan1\n ip address 198.51.100.140 255.255.255.224\nend\n")
w("/srv/www/index.html", b"<html><body><h1>lab intranet</h1><p>benign page</p></body></html>\n")
for u in ("labuser", "labadmin"):
    w(f"/home/{u}/notes.txt", b"lab notes\n")
os.system("chown -R ftpuser:ftpuser /home/ftpuser/files; chown -R labuser:labuser /home/labuser; chown -R labadmin:labadmin /home/labadmin")
