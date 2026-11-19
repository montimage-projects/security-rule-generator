"""Mock Cisco BroadWorks OCI server for the rule-232 lab (standard library only).

- TCP 2208 and 2220: OCI-P. Reads each client document (until "</BroadsoftDocument>" in ASCII or
  UTF-16, or 0.5 s idle) and answers with a canned OCI-P response + "\n" (spec R21 section 3.2/8).
- TCP 80: HTTP. POST /webservice/services/ProvisioningService answers a canned SOAP
  processOCIMessageReturn / processMessageReturn; GET / returns an HTML page with <!DOCTYPE html>.

The mock NEVER parses XML and never resolves entities: it only produces realistic server replies.
"""
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HDR = ('<?xml version="1.0" encoding="ISO-8859-1"?>\n<BroadsoftDocument protocol="OCI" xmlns="C" '
       'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><sessionId xmlns="">mock</sessionId>')
AUTH_RESP = HDR + ('<command xsi:type="AuthenticationResponse" xmlns=""><userId>admin</userId>'
                   '<nonce>1700000000000</nonce><passwordAlgorithm>MD5</passwordAlgorithm></command>'
                   '</BroadsoftDocument>')
LOGIN_RESP = HDR + ('<command xsi:type="LoginResponse14sp4" xmlns=""><loginType>Provisioning</loginType>'
                    '<locale>en_US</locale><encoding>ISO-8859-1</encoding><isEnterprise>false</isEnterprise>'
                    '<passwordExpiresDays>-2147483648</passwordExpiresDays></command></BroadsoftDocument>')
OK_RESP = HDR + '<command echo="" xsi:type="c:SuccessResponse" xmlns:c="C" xmlns=""/></BroadsoftDocument>'
ERR_RESP = HDR + ('<command type="Error" echo="" xsi:type="c:ErrorResponse" xmlns:c="C" xmlns="">'
                  '<summary>[Error 4962] Invalid OCI XML document.</summary>'
                  '<summaryEnglish>[Error 4962] Invalid OCI XML document.</summaryEnglish></command>'
                  '</BroadsoftDocument>')
ENDS = [b"</BroadsoftDocument>", "</BroadsoftDocument>".encode("utf-16-le"),
        "</BroadsoftDocument>".encode("utf-16-be")]


def answer(doc: bytes) -> str:
    if b"AuthenticationRequest" in doc:
        return AUTH_RESP
    if b"LoginRequest" in doc:
        return LOGIN_RESP
    if b"<!DOCTYPE" in doc or b"<\x00!\x00" in doc or b"\x00<\x00!" in doc:
        return ERR_RESP
    return OK_RESP


def oci_client(conn: socket.socket) -> None:
    conn.settimeout(0.5)
    buf = b""
    try:
        while True:
            try:
                data = conn.recv(65535)
            except socket.timeout:
                data = None
            if data == b"":
                break
            if data:
                buf += data
            done = any(e in buf for e in ENDS) or (data is None and buf)
            if done:
                conn.sendall(answer(buf).encode("iso-8859-1") + b"\n")
                buf = b""
    except OSError:
        pass
    finally:
        conn.close()


def oci_listener(port: int) -> None:
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(64)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=oci_client, args=(c,), daemon=True).start()


SOAP = ('<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope '
        'xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        '<soapenv:Body><ns1:{op}Response soapenv:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" '
        'xmlns:ns1="urn:com:broadsoft:webservice"><{op}Return xsi:type="xsd:string">{ret}</{op}Return>'
        '</ns1:{op}Response></soapenv:Body></soapenv:Envelope>')
HTML = ('<!DOCTYPE html>\n<html><head><title>BroadWorks</title></head>'
        '<body><p>BroadWorks Provisioning Service</p></body></html>\n')


def esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class Http(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code: int, ctype: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):  # noqa: N802
        self._send(200, "text/html", HTML.encode())

    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
        op = "processMessage" if b"processMessage" in body else "processOCIMessage"
        self._send(200, "text/xml; charset=utf-8", SOAP.format(op=op, ret=esc(answer(body))).encode())

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    for p in (2208, 2220):
        threading.Thread(target=oci_listener, args=(p,), daemon=True).start()
    print("mock OCI-P on 2208/2220, SOAP/HTML on 80", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 80), Http).serve_forever()
