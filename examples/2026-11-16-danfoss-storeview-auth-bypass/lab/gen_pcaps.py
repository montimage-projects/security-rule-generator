#!/usr/bin/env python3
"""Generate lab pcaps for the Danfoss StoreView XML auth-bypass rule.

Synthetic traffic only; no real host is contacted.
"""
from scapy.all import Ether, IP, TCP, Raw, wrpcap
import os

OUT = os.path.dirname(os.path.abspath(__file__))
CLIENT = "10.0.0.10"
SERVER = "10.0.0.20"
CMAC = "00:11:22:33:44:55"
SMAC = "66:77:88:99:aa:bb"
CPORT = 40000
SPORT = 8080


def flow(name, request_body, response_body, request_path="/xml.cgi"):
    cseq = 1000
    sseq = 5000
    packets = []
    t = 1700000000.0

    def add(pkt):
        nonlocal t
        # Rebuild once so Scapy fills IP/TCP checksums, then restore timestamp.
        del pkt[IP].chksum
        del pkt[TCP].chksum
        pkt = Ether(bytes(pkt))
        pkt.time = t
        t += 0.01
        packets.append(pkt)

    # 3-way handshake
    add(Ether(src=CMAC, dst=SMAC) / IP(src=CLIENT, dst=SERVER) / TCP(sport=CPORT, dport=SPORT, flags="S", seq=cseq))
    add(Ether(src=SMAC, dst=CMAC) / IP(src=SERVER, dst=CLIENT) / TCP(sport=SPORT, dport=CPORT, flags="SA", seq=sseq, ack=cseq + 1))
    add(Ether(src=CMAC, dst=SMAC) / IP(src=CLIENT, dst=SERVER) / TCP(sport=CPORT, dport=SPORT, flags="A", seq=cseq + 1, ack=sseq + 1))

    req = (
        "POST %s HTTP/1.1\r\n"
        "Host: %s:%d\r\n"
        "User-Agent: curl/8.5.0\r\n"
        "Accept: */*\r\n"
        "Content-Type: text/xml\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s" % (request_path, SERVER, SPORT, len(request_body), request_body)
    ).encode()

    add(Ether(src=CMAC, dst=SMAC) / IP(src=CLIENT, dst=SERVER) / TCP(sport=CPORT, dport=SPORT, flags="PA", seq=cseq + 1, ack=sseq + 1) / Raw(req))
    cseq += 1 + len(req)
    add(Ether(src=SMAC, dst=CMAC) / IP(src=SERVER, dst=CLIENT) / TCP(sport=SPORT, dport=CPORT, flags="A", seq=sseq + 1, ack=cseq))

    resp = (
        "HTTP/1.1 200 OK\r\n"
        "Server: Danfoss SM800A\r\n"
        "Content-Type: text/xml\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s" % (len(response_body), response_body)
    ).encode()
    add(Ether(src=SMAC, dst=CMAC) / IP(src=SERVER, dst=CLIENT) / TCP(sport=SPORT, dport=CPORT, flags="PA", seq=sseq + 1, ack=cseq) / Raw(resp))
    sseq += 1 + len(resp)
    add(Ether(src=CMAC, dst=SMAC) / IP(src=CLIENT, dst=SERVER) / TCP(sport=CPORT, dport=SPORT, flags="A", seq=cseq, ack=sseq))

    # close
    add(Ether(src=CMAC, dst=SMAC) / IP(src=CLIENT, dst=SERVER) / TCP(sport=CPORT, dport=SPORT, flags="FA", seq=cseq, ack=sseq))
    add(Ether(src=SMAC, dst=CMAC) / IP(src=SERVER, dst=CLIENT) / TCP(sport=SPORT, dport=CPORT, flags="FA", seq=sseq, ack=cseq + 1))
    add(Ether(src=CMAC, dst=SMAC) / IP(src=CLIENT, dst=SERVER) / TCP(sport=CPORT, dport=SPORT, flags="A", seq=cseq + 1, ack=sseq + 1))

    path = os.path.join(OUT, name)
    wrpcap(path, packets)
    print(path)


attack_eds = '<cmd user="" password="87796" lang="English" version="C" action="getauth" eds_only="1"></cmd>'
attack_quantum = '<cmd user="" password="87796" lang="English" version="C" action="getauth" quantum_only="1"></cmd>'
attack_reordered = "<cmd action='getauth' eds_only='1' password='87796' user=''></cmd>"
benign = '<cmd user="admin" password="S3cret!" lang="English" version="C" action="getauth"></cmd>'
ok_resp = '<?xml version="1.0" encoding="utf-8"?><resp action="getauth" error="0"><authtype>16777215</authtype><accesslevel>1</accesslevel></resp>'
bad_resp = '<?xml version="1.0" encoding="utf-8"?><resp action="getauth" error="15"></resp>'

flow("attack_eds.pcap", attack_eds, ok_resp)
flow("attack_quantum.pcap", attack_quantum, ok_resp)
flow("attack_reordered.pcap", attack_reordered, ok_resp)
flow("benign_login.pcap", benign, bad_resp)
