#!/usr/bin/env python3
"""TLS 1.2 client for the g3-tls-c2 lab (stdlib ssl only).
Mode -> SNI mapping (the per-mode marker written into the ClientHello server_name extension):
  msf-tls        : no SNI           (T1573.002 encrypted C2 channel, self-signed cert)
  cloud-onedrive : onedrive.live.com (T1537  Transfer Data to Cloud Account)
  cloud-gdrive   : www.googleapis.com(T1567.002 Exfiltration over Web Service: Google Drive)
  benign         : www.example.com   (normal TLS to a normal site)
No certificate verification (lab self-signed); SNI is still sent. Sends a short inert payload."""
import socket, ssl, sys, time
host = sys.argv[1]; mode = sys.argv[2] if len(sys.argv) > 2 else "benign"
SNI = {"msf-tls": None, "cloud-onedrive": "onedrive.live.com",
       "cloud-gdrive": "www.googleapis.com", "benign": "www.example.com"}
sni = SNI.get(mode, "www.example.com")
# inert per-mode application payload (encrypted on the wire; shown here for provenance only)
PAYLOAD = {"msf-tls": b"GET /A6_ HTTP/1.1\r\nHost: c2\r\n\r\n",
           "cloud-onedrive": b"PUT /v1.0/me/drive/root:/report.bin:/content HTTP/1.1\r\nHost: onedrive.live.com\r\n\r\nINERT",
           "cloud-gdrive": b"POST /upload/drive/v3/files?uploadType=media HTTP/1.1\r\nHost: www.googleapis.com\r\n\r\nINERT",
           "benign": b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"}
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.maximum_version = ssl.TLSVersion.TLSv1_2
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
time.sleep(2)  # let tcpdump + server start
n = 3 if mode != "benign" else 4
ok = 0
for i in range(n):
    try:
        raw = socket.create_connection((host, 443), timeout=5)
        s = ctx.wrap_socket(raw, server_hostname=sni)  # server_hostname=None => no SNI
        s.sendall(PAYLOAD.get(mode, b"ping"))
        s.recv(4096)
        s.close(); ok += 1
        print("conn %d ok sni=%r cipher=%s" % (i, sni, s.version() if False else "TLSv1.2"), flush=True)
    except Exception as e:
        print("conn %d err: %s" % (i, e), flush=True)
    time.sleep(0.3)
if ok == 0:
    sys.exit("Error: no TLS connection succeeded")
