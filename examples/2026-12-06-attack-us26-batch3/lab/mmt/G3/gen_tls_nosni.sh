#!/bin/sh
# Builds two real TLS 1.2 sessions on loopback with no SNI (client connects by IP, server_hostname=None):
#   tls_nosni_san.pcap   -> server certificate WITH subjectAltName (negative for rule 418)
#   tls_nosni_nosan.pcap -> server certificate WITHOUT subjectAltName (positive control)
# Runs inside python:3.12-slim (stdlib ssl + openssl CLI), --network none; a tcpdump sidecar shares the netns.
set -e
cd /w
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout san.key -out san.crt -subj "/CN=intranet.lab.invalid" -addext "subjectAltName=DNS:intranet.lab.invalid,IP:127.0.0.1" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout nosan.key -out nosan.crt -subj "/C=US/ST=Ohio/L=Labtown/O=Labcorp/CN=lab-handler.invalid" 2>/dev/null
cat > tlspair.py <<'EOF'
import ssl, socket, threading, sys, time
crt, key, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.maximum_version = ssl.TLSVersion.TLSv1_2; sctx.load_cert_chain(crt, key)
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(('127.0.0.1', port)); ls.listen(4)
def srv():
    for _ in range(2):
        c, _a = ls.accept()
        try:
            s = sctx.wrap_socket(c, server_side=True); s.recv(1024); s.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'); s.close()
        except Exception as e: print('srv', e)
t = threading.Thread(target=srv, daemon=True); t.start()
cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); cctx.check_hostname = False; cctx.verify_mode = ssl.CERT_NONE; cctx.maximum_version = ssl.TLSVersion.TLSv1_2
for _ in range(2):
    s = cctx.wrap_socket(socket.create_connection(('127.0.0.1', port)), server_hostname=None)
    s.sendall(b'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n'); s.recv(1024); s.close(); time.sleep(0.3)
t.join(2)
EOF
sleep 2
python3 tlspair.py san.crt san.key 443
sleep 1; touch phase1.done; sleep 3
python3 tlspair.py nosan.crt nosan.key 443
sleep 2
