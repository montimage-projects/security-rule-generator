"""DHCP peers for the lab, written with scapy (emulators, not real tools):
client <mac> <n>  : n normal DORA exchanges from distinct client MACs, 2 s apart (benign trace)
rogue             : a rogue DHCP server (this host, 192.0.2.67) answers the DISCOVER of a new client with its own OFFER/ACK
                    (router and DNS = 192.0.2.67), as the "servidor DHCP" step after DHCPig exhausted the legitimate pool.
"""
import sys, time, random
from scapy.all import Ether, IP, UDP, BOOTP, DHCP, sendp, sniff, mac2str, conf, get_if_hwaddr
conf.verb = 0
IFACE = "eth0"
ME = "192.0.2.67"

def opt(pkt, name):
    for o in pkt[DHCP].options:
        if isinstance(o, tuple) and o[0] == name:
            return o[1]
    return None

def discover(mac, xid):
    return Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67) / \
        BOOTP(chaddr=[mac2str(mac)], xid=xid, flags=0x8000) / DHCP(options=[("message-type", "discover"), ("hostname", "ws-%04x" % (xid & 0xffff)), ("param_req_list", [1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252]), "end"])

def request(mac, xid, ip, sid):
    return Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67) / \
        BOOTP(chaddr=[mac2str(mac)], xid=xid, flags=0x8000) / DHCP(options=[("message-type", "request"), ("server_id", sid), ("requested_addr", ip), "end"])

def reply(kind, mac, xid, ip):
    return Ether(src=get_if_hwaddr(IFACE), dst="ff:ff:ff:ff:ff:ff") / IP(src=ME, dst="255.255.255.255") / UDP(sport=67, dport=68) / \
        BOOTP(op=2, yiaddr=ip, siaddr=ME, chaddr=[mac2str(mac)], xid=xid, flags=0x8000) / \
        DHCP(options=[("message-type", kind), ("server_id", ME), ("lease_time", 3600), ("subnet_mask", "255.255.255.224"), ("router", ME), ("name_server", ME), "end"])

def dora(mac, xid, rogue=False):
    got = {}
    def on(p):
        if p.haslayer(BOOTP) and p[BOOTP].op == 2 and p[BOOTP].xid == xid and opt(p, "message-type") == 2:
            got.setdefault("offer", p)
    if rogue:
        sendp(discover(mac, xid), iface=IFACE)
        time.sleep(0.05)
        sendp(reply("offer", mac, xid, "192.0.2.99"), iface=IFACE)
        time.sleep(0.2)
        sendp(request(mac, xid, "192.0.2.99", ME), iface=IFACE)
        time.sleep(0.05)
        sendp(reply("ack", mac, xid, "192.0.2.99"), iface=IFACE)
        return True
    import threading
    t = threading.Thread(target=lambda: sniff(iface=IFACE, filter="udp and port 68", prn=on, timeout=4, stop_filter=lambda p: "offer" in got))
    t.start(); time.sleep(0.3)
    sendp(discover(mac, xid), iface=IFACE)
    t.join()
    if "offer" not in got:
        print("no offer for", mac); return False
    o = got["offer"]
    sendp(request(mac, xid, o[BOOTP].yiaddr, opt(o, "server_id")), iface=IFACE)
    time.sleep(1)
    print("lease", mac, o[BOOTP].yiaddr)
    return True

if __name__ == "__main__":
    random.seed(57)
    if sys.argv[1] == "client":
        ok = 0
        for i in range(int(sys.argv[2])):
            ok += dora("02:00:5e:10:00:%02x" % (i + 1), random.getrandbits(32))
            time.sleep(2)
        sys.exit(0 if ok == int(sys.argv[2]) else 1)
    elif sys.argv[1] == "rogue":
        for i in range(2):
            dora("02:00:5e:20:00:%02x" % (i + 1), random.getrandbits(32), rogue=True)
            time.sleep(1)
    else:
        sys.exit(2)
