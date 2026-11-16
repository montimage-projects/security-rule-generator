#!/usr/bin/env python3
"""Generate FTP brute force attack traffic in the lab."""
import socket
import time
import struct
from scapy.all import *

# Lab network
C = "172.19.0.3"   # attacker (will be assigned by Docker)
S = None             # victim (unknown until runtime)
SPORT = None

def discover_victim():
    """Discover the victim container's IP by sending a probe."""
    # We'll use the Docker DNS or ARP to find the victim
    # The victim is the fauria/vsftpd container
    # Let's try to resolve via DNS
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1)
        # Try to connect to common container IPs
        for ip in ["172.19.0.2", "172.19.0.3", "172.19.0.4", "172.19.0.5"]:
            try:
                s.connect((ip, 21))
                return ip
            except:
                continue
    except:
        pass
    return None

def build_ftp_bruteforce_pcap():
    """Build a pcap with FTP brute force attack traffic."""
    # Get our own IP
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 53))
        my_ip = s.getsockname()[0]
    except:
        my_ip = "10.0.0.100"
    finally:
        s.close()

    # Find victim via ARP/UDP probe
    victim_ip = None
    for ip in ["172.19.0.2", "172.19.0.3", "172.19.0.4", "172.19.0.5", "172.19.0.6"]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.5)
            s.connect((ip, 21))
            s.send(b"")
            s.recv(1)
            victim_ip = ip
            s.close()
            break
        except:
            try:
                s.close()
            except:
                pass

    if not victim_ip:
        print("ERROR: Could not find FTP server. Trying fallback...")
        victim_ip = "172.19.0.2"
        my_ip = "172.19.0.100"

    print(f"Attacker: {my_ip}, Victim: {victim_ip}")

    pkts = []
    attacker_mac = "02:00:00:00:00:01"
    victim_mac = "02:00:00:00:00:02"

    # We'll build the pcap with Scapy
    # FTP brute force: multiple USER/PASS with 530 responses
    usernames = ["root", "admin", "test", "ftp", "user", "guest", "oracle", "mysql"]
    passwords = ["password", "123456", "admin", "test", "ftp", "pass", "root", "letmein"]

    sport = 40001
    seq_c = 1000
    seq_s = 5000
    ack_c = 5001
    ack_s = 1001

    for i, (user, pwd) in enumerate(zip(usernames, passwords)):
        # TCP handshake for each attempt (or reuse existing connection)
        # For simplicity, let's use one connection with multiple login attempts

        if i == 0:
            # First connection - full TCP handshake
            # SYN
            pkts.append(Ether(src=attacker_mac, dst=victim_mac)/
                       IP(src=my_ip, dst=victim_ip)/
                       TCP(sport=sport, dport=21, flags="S", seq=seq_c))
            # SYN-ACK
            pkts.append(Ether(src=victim_mac, dst=attacker_mac)/
                       IP(src=victim_ip, dst=my_ip)/
                       TCP(sport=21, dport=sport, flags="SA", seq=seq_s, ack=seq_c+1))
            # ACK
            pkts.append(Ether(src=attacker_mac, dst=victim_mac)/
                       IP(src=my_ip, dst=victim_ip)/
                       TCP(sport=sport, dport=21, flags="A", seq=seq_c+1, ack=seq_s+1))

        # USER command
        user_cmd = f"USER {user}\r\n"
        pkts.append(Ether(src=attacker_mac, dst=victim_mac)/
                   IP(src=my_ip, dst=victim_ip)/
                   TCP(sport=sport, dport=21, flags="PA", seq=ack_c, ack=ack_s)/
                   Raw(load=user_cmd.encode()))
        ack_c += len(user_cmd) + 1

        # 530 response to USER
        user_resp = f"530 Login incorrect\r\n"
        pkts.append(Ether(src=victim_mac, dst=attacker_mac)/
                   IP(src=victim_ip, dst=my_ip)/
                   TCP(sport=21, dport=sport, flags="PA", seq=ack_s, ack=ack_c)/
                   Raw(load=user_resp.encode()))
        ack_s += len(user_resp) + 1

        # PASS command
        pass_cmd = f"PASS {pwd}\r\n"
        pkts.append(Ether(src=attacker_mac, dst=victim_mac)/
                   IP(src=my_ip, dst=victim_ip)/
                   TCP(sport=sport, dport=21, flags="PA", seq=ack_c, ack=ack_s)/
                   Raw(load=pass_cmd.encode()))
        ack_c += len(pass_cmd) + 1

        # 530 response to PASS
        pass_resp = f"530 Login incorrect\r\n"
        pkts.append(Ether(src=victim_mac, dst=attacker_mac)/
                   IP(src=victim_ip, dst=my_ip)/
                   TCP(sport=21, dport=sport, flags="PA", seq=ack_s, ack=ack_c)/
                   Raw(load=pass_resp.encode()))
        ack_s += len(pass_resp) + 1

        # Small delay between attempts
        time.sleep(0.1)

    # Add a benign FTP session at the end (successful login)
    sport2 = 40100
    seq_c2 = 2000
    seq_s2 = 6000
    ack_c2 = 6001
    ack_s2 = 2001

    # SYN
    pkts.append(Ether(src=attacker_mac, dst=victim_mac)/
               IP(src=my_ip, dst=victim_ip)/
               TCP(sport=sport2, dport=21, flags="S", seq=seq_c2))
    # SYN-ACK
    pkts.append(Ether(src=victim_mac, dst=attacker_mac)/
               IP(src=victim_ip, dst=my_ip)/
               TCP(sport=21, dport=sport2, flags="SA", seq=seq_s2, ack=seq_c2+1))
    # ACK
    pkts.append(Ether(src=attacker_mac, dst=victim_mac)/
               IP(src=my_ip, dst=victim_ip)/
               TCP(sport=sport2, dport=21, flags="A", seq=seq_c2+1, ack=seq_s2+1))

    # USER testuser
    user_cmd2 = "USER testuser\r\n"
    pkts.append(Ether(src=attacker_mac, dst=victim_mac)/
               IP(src=my_ip, dst=victim_ip)/
               TCP(sport=sport2, dport=21, flags="PA", seq=ack_c2, ack=ack_s2)/
               Raw(load=user_cmd2.encode()))
    ack_c2 += len(user_cmd2) + 1

    # 230 response (logged in)
    login_resp = "230 Login successful\r\n"
    pkts.append(Ether(src=victim_mac, dst=attacker_mac)/
               IP(src=victim_ip, dst=my_ip)/
               TCP(sport=21, dport=sport2, flags="PA", seq=ack_s2, ack=ack_c2)/
               Raw(load=login_resp.encode()))

    wrpcap("/lab/out/attack.pcap", pkts)
    print(f"Generated {len(pkts)} packets to /lab/out/attack.pcap")

if __name__ == "__main__":
    build_ftp_bruteforce_pcap()
