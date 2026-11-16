#!/usr/bin/env python3
"""Generate HTTP/2 Rapid Reset attack pcap using Scapy.
Uses port 443 (standard HTTPS) and separate TCP segments for each frame.
"""
from scapy.all import Ether, IP, TCP, Raw, wrpcap
import struct

C = "10.0.0.1"  # Client
S = "10.0.0.2"  # Server (victim)
SPORT = 40000
DPORT = 443  # Standard HTTPS port

# HTTP/2 connection preface
HTTP2_PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'

def http2_frame(frame_type, flags, stream_id, payload=b''):
    """Build an HTTP/2 frame with 4-byte length."""
    length = len(payload)
    frame = struct.pack('!I', length)
    frame += struct.pack('B', frame_type)
    frame += struct.pack('B', flags)
    frame += struct.pack('!I', stream_id & 0x7FFFFFFF)
    frame += payload
    return frame

def build_tcp_flow():
    """Build a complete TCP flow with HTTP/2 rapid reset frames."""
    pkts = []
    
    # TCP 3-way handshake
    pkts.append(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
                 IP(src=C, dst=S) /
                 TCP(sport=SPORT, dport=DPORT, flags="S", seq=1000, ack=0))
    pkts.append(Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01") /
                 IP(src=S, dst=C) /
                 TCP(sport=DPORT, dport=SPORT, flags="SA", seq=5000, ack=1001))
    pkts.append(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
                 IP(src=C, dst=S) /
                 TCP(sport=SPORT, dport=DPORT, flags="A", seq=1001, ack=5001))
    
    # Client sends HTTP/2 connection preface in its own packet
    pkts.append(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
                 IP(src=C, dst=S) /
                 TCP(sport=SPORT, dport=DPORT, flags="PA", seq=1001, ack=5001) /
                 Raw(load=HTTP2_PREFACE))
    
    # Client sends SETTINGS
    settings_payload = struct.pack('!HI', 0x0001, 4096)
    settings_frame = http2_frame(0x04, 0x00, 0, settings_payload)
    pkts.append(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
                 IP(src=C, dst=S) /
                 TCP(sport=SPORT, dport=DPORT, flags="PA", seq=1001 + len(HTTP2_PREFACE), ack=5001) /
                 Raw(load=settings_frame))
    
    # Server sends SETTINGS ACK
    settings_ack = http2_frame(0x04, 0x01, 0)
    pkts.append(Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01") /
                 IP(src=S, dst=C) /
                 TCP(sport=DPORT, dport=SPORT, flags="PA", seq=5001, ack=1001 + len(HTTP2_PREFACE) + len(settings_frame)) /
                 Raw(load=settings_ack))
    
    # Generate rapid-reset streams: HEADERS + RST_STREAM in separate packets
    seq_c = 1001 + len(HTTP2_PREFACE) + len(settings_frame)
    seq_s = 5001 + len(settings_ack)
    
    num_streams = 50
    for i in range(num_streams):
        stream_id = (i * 2) + 1
        
        # HEADERS frame in its own packet
        headers_payload = b'\x82\x86\x84\x1e\x83'
        headers_frame = http2_frame(0x01, 0x04, stream_id, headers_payload)
        
        pkts.append(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
                     IP(src=C, dst=S) /
                     TCP(sport=SPORT, dport=DPORT, flags="PA", seq=seq_c, ack=seq_s) /
                     Raw(load=headers_frame))
        seq_c += len(headers_frame)
        
        # RST_STREAM in its own packet
        rst_payload = struct.pack('!I', 0)
        rst_frame = http2_frame(0x03, 0x00, stream_id, rst_payload)
        
        pkts.append(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
                     IP(src=C, dst=S) /
                     TCP(sport=SPORT, dport=DPORT, flags="PA", seq=seq_c, ack=seq_s) /
                     Raw(load=rst_frame))
        seq_c += len(rst_frame)
    
    # Final ACK from server
    pkts.append(Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01") /
                 IP(src=S, dst=C) /
                 TCP(sport=DPORT, dport=SPORT, flags="A", seq=seq_s, ack=seq_c))
    
    return pkts

if __name__ == '__main__':
    attack_pkts = build_tcp_flow()
    wrpcap('/tmp/mrg-eval4/G-h2rapidreset/repo/check/lab/230.http2_rapid_reset/out/attack.pcap', attack_pkts)
    print(f"Attack pcap: {len(attack_pkts)} packets")
