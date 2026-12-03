"""Receive-only stager emulator: stands in for the compromised Windows host of the CIC-IDS2017
Infiltration stage. It opens the reverse TCP connection the Metasploit stager would, reads the
4-byte little-endian length and the staged payload the multi/handler sends, and NEVER executes it.
The bytes a detector sees are on the wire; no compromise happens.

Usage: emu.py <handler-host>
"""
import binascii
import socket
import struct
import sys
import time

host = sys.argv[1]
time.sleep(2)  # let tcpdump start
s = None
for _ in range(60):                      # the real msfconsole handler takes a while to bind
    try:
        s = socket.create_connection((host, 4444), timeout=5)
        break
    except OSError:
        time.sleep(2)
if s is None:
    sys.exit("Error: the handler never accepted a connection on 4444.")
s.settimeout(30)
data = b""
try:
    while len(data) < 300000:            # read the length prefix and the whole stage
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
except OSError:
    pass
finally:
    s.close()
if len(data) < 16:
    sys.exit("Error: the handler sent no stage (%d bytes)." % len(data))
length = struct.unpack("<I", data[:4])[0]
print("received %d bytes, length prefix %d, stage starts %s"
      % (len(data), length, binascii.hexlify(data[4:24]).decode()))
# The stage is discarded. Nothing is run.
