#!/usr/bin/env python3
"""Simple HTTP/2 server for lab testing.
Listens on port 8443, handles HTTP/2 connection preface and frames.
"""
import socket
import struct
import sys

HTTP2_PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'

def send_frame(sock, frame_type, flags, stream_id, payload=b''):
    """Send an HTTP/2 frame."""
    length = len(payload)
    frame = struct.pack('!I', length)
    frame += struct.pack('B', frame_type)
    frame += struct.pack('B', flags)
    frame += struct.pack('!I', stream_id & 0x7FFFFFFF)
    frame += payload
    sock.sendall(frame)

def parse_frames(data):
    """Parse HTTP/2 frames from data. Returns list of frames and remaining data."""
    frames = []
    offset = 0
    while offset + 9 <= len(data):
        length = struct.unpack('!I', data[offset:offset+4])[0]
        if offset + 9 + length > len(data):
            break
        frame_type = data[offset+4]
        flags = data[offset+5]
        stream_id = struct.unpack('!I', data[offset+6:offset+10])[0] & 0x7FFFFFFF
        payload = data[offset+10:offset+10+length]
        frames.append({'type': frame_type, 'flags': flags, 'stream_id': stream_id, 'payload': payload})
        offset += 9 + length
    return frames, data[offset:]

def main():
    host = '0.0.0.0'
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8443
    
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(5)
    print(f"HTTP/2 server listening on {host}:{port}", flush=True)
    
    while True:
        conn, addr = server.accept()
        print(f"Connection from {addr}", flush=True)
        
        # Read connection preface
        preface = b''
        while len(preface) < len(HTTP2_PREFACE):
            chunk = conn.recv(len(HTTP2_PREFACE) - len(preface))
            if not chunk:
                break
            preface += chunk
        
        if preface != HTTP2_PREFACE:
            print(f"Invalid preface: {preface[:30]}", flush=True)
            conn.close()
            continue
        
        print("Received HTTP/2 connection preface", flush=True)
        
        # Process frames
        buf = b''
        while True:
            try:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
                
                while True:
                    frames, buf = parse_frames(buf)
                    if not frames:
                        break
                    
                    for frame in frames:
                        ftype = frame['type']
                        flags = frame['flags']
                        sid = frame['stream_id']
                        
                        if ftype == 0x04:  # SETTINGS
                            print(f"Received SETTINGS on stream 0, flags={flags}", flush=True)
                            if flags & 0x01:  # ACK
                                print("SETTINGS ACK received", flush=True)
                            else:
                                # Send SETTINGS ACK
                                send_frame(conn, 0x04, 0x01, 0)
                                print("Sent SETTINGS ACK", flush=True)
                        elif ftype == 0x01:  # HEADERS
                            print(f"Received HEADERS on stream {sid}, flags={flags}", flush=True)
                            # Send HEADERS + DATA response
                            response = b'HTTP/2 200 OK\r\nContent-Type: text/plain\r\n\r\nOK'
                            # Minimal HEADERS with pseudo-headers
                            headers_payload = b'\x82\x86\x84\x1e\x83'
                            send_frame(conn, 0x01, 0x04, sid, headers_payload)  # HEADERS END_HEADERS
                            send_frame(conn, 0x00, 0x01, sid, response)  # DATA END_STREAM
                            print("Sent response", flush=True)
                        elif ftype == 0x03:  # RST_STREAM
                            error_code = struct.unpack('!I', frame['payload'][:4])[0]
                            print(f"Received RST_STREAM on stream {sid}, error={error_code}", flush=True)
                        elif ftype == 0x08:  # WINDOW_UPDATE
                            print(f"Received WINDOW_UPDATE on stream {sid}", flush=True)
                        else:
                            print(f"Received frame type {ftype} on stream {sid}", flush=True)
                        
            except Exception as e:
                print(f"Error: {e}", flush=True)
                break
        
        conn.close()
        print("Connection closed", flush=True)

if __name__ == '__main__':
    main()
