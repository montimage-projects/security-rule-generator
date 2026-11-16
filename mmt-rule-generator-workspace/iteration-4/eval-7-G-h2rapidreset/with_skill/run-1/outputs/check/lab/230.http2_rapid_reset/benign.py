#!/usr/bin/env python3
"""Benign HTTP/2 traffic generator for lab testing.
Sends normal HTTP/2 GET requests.
"""
import socket
import struct
import sys
import time

HTTP2_PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'

def send_frame(sock, frame_type, flags, stream_id, payload=b''):
    """Send an HTTP/2 frame."""
    length = len(payload)
    frame = struct.pack('!IB', length, frame_type)
    frame += struct.pack('!I', stream_id & 0x7FFFFFFF)
    frame += struct.pack('B', flags)
    frame += payload

def send_settings(sock):
    """Send HTTP/2 SETTINGS frame."""
    payload = struct.pack('!HI', 1, 4096)
    send_frame(sock, 0x04, 0x00, 0, payload)

def send_get_request(sock, stream_id):
    """Send a normal HTTP/2 GET request."""
    # HEADERS with pseudo-headers
    headers_payload = b'\x82\x86\x84\x1e\x83'
    send_frame(sock, 0x01, 0x05, stream_id, headers_payload)  # END_HEADERS + END_STREAM

def main():
    host = sys.argv[1] if len(sys.argv) > 1 else 'victim'
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8443
    num_requests = int(sys.argv[3]) if len(sys.argv) > 3 else 5
    
    print(f"Sending {num_requests} normal HTTP/2 GET requests to {host}:{port}...", flush=True)
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((host, port))
    
    sock.sendall(HTTP2_PREFACE)
    send_settings(sock)
    
    try:
        sock.settimeout(2)
        data = sock.recv(4096)
    except:
        pass
    
    for i in range(num_requests):
        stream_id = (i * 2) + 1
        send_get_request(sock, stream_id)
        time.sleep(0.1)  # Small delay between requests
    
    time.sleep(2)
    sock.close()
    print("Done", flush=True)

if __name__ == '__main__':
    main()
