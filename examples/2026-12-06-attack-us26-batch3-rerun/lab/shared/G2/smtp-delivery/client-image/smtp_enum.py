#!/usr/bin/env python3
"""SMTP recipient enumeration (T1589.002) -- clean-room reimplementation of what bulk email
verifiers / theHarvester SMTP verify do: one SMTP session, EHLO, then per candidate MAIL FROM +
RCPT TO reading 250 (valid) vs 550 (unknown), RSET, repeat. No DATA is ever sent. alice/bob/hr
exist on the victim, the rest do not. Exits non-zero if valid/invalid are not separated."""
import socket, sys, time
host = sys.argv[1] if len(sys.argv) > 1 else "victim"
port = 25
candidates = ["alice", "bob", "hr", "admin", "john", "dave", "mallory", "root", "postmaster", "sales"]
def recv(s):
    time.sleep(0.05)
    return s.recv(2048).decode(errors="replace")
s = socket.create_connection((host, port), timeout=25)
print(recv(s).strip())
s.sendall(b"EHLO verifier.recon.test\r\n"); print(recv(s).strip())
valid = invalid = 0
for u in candidates:
    s.sendall(b"MAIL FROM:<probe@recon.test>\r\n"); recv(s)
    s.sendall(f"RCPT TO:<{u}@lab.test>\r\n".encode()); r = recv(s)
    code = r[:3]
    if code == "250": valid += 1
    elif code == "550": invalid += 1
    print(f"{u}: {r.strip()}")
    s.sendall(b"RSET\r\n"); recv(s)
s.sendall(b"QUIT\r\n"); recv(s); s.close()
print(f"enum: {valid} valid, {invalid} invalid")
if valid < 1 or invalid < 1:
    sys.exit("Error: enumeration did not separate valid from invalid recipients")
