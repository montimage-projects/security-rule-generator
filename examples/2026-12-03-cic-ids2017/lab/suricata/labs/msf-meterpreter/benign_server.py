"""Benign look-alike server for the msf-meterpreter lab: it answers each client with a length-prefixed
ordinary Windows PE (the standard 'MZ', 0x90 0x00 0x03 ... DOS header and stub), the shape of a normal
tool download. It is NOT the Metasploit staged bootstrap (MZ followed by E8 00000000 5B ...), so the
Meterpreter rules must stay silent on it. Standard library only.
"""
import socket
import struct

# A minimal but real DOS/PE header: 'MZ', then the standard DOS stub bytes, padded.
PE = (b"MZ" + bytes([0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00])
      + b"\x00" * 4000 + b"This program cannot be run in DOS mode.\r\n" + b"\x00" * 2000)

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 4444))
srv.listen(8)
srv.settimeout(300)
while True:
    try:
        conn, _ = srv.accept()
    except socket.timeout:
        break
    conn.sendall(struct.pack("<I", len(PE)) + PE)
    conn.close()
