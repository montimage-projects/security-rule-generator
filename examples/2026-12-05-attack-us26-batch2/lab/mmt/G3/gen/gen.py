#!/usr/bin/env python3
"""Crafted Scapy traces for issue #91 batch 2, group G3 (MMT rules 360-371).
Every packet is synthesised from protocol specs and tool source (cited in rulegen/mmt-G3.md);
no dataset bytes. Fixed seed and epoch: two runs produce identical pcaps.
Usage: python3 gen.py OUTDIR"""
import os, sys, random, struct, uuid
from scapy.all import Ether, IP, TCP, Raw, wrpcap

random.seed(91)
EPOCH = 1700000000.0
OUT = sys.argv[1] if len(sys.argv) > 1 else "pcap"
os.makedirs(OUT, exist_ok=True)

def rb(n):
    return bytes(random.getrandbits(8) for _ in range(n))

class Clock:
    def __init__(self, t): self.t = t
    def step(self, d=0.001):
        self.t += d; return self.t

def session(pkts, clk, cli, srv, sport, dport, msgs, gap=0.002):
    """msgs: list of (dir, payload), dir 'c' client->server or 's' server->client."""
    cm = "02:42:ac:10:00:%02x" % (int(cli.split('.')[-1]) & 0xff)
    sm = "02:42:ac:10:01:%02x" % (int(srv.split('.')[-1]) & 0xff)
    cs, ss = random.randint(1, 2**31), random.randint(1, 2**31)
    def P(d, flags, payload=b""):
        if d == 'c':
            p = Ether(src=cm, dst=sm)/IP(src=cli, dst=srv, ttl=128)/TCP(sport=sport, dport=dport, flags=flags, seq=cs, ack=ss, window=64240)
        else:
            p = Ether(src=sm, dst=cm)/IP(src=srv, dst=cli, ttl=64)/TCP(sport=dport, dport=sport, flags=flags, seq=ss, ack=cs, window=64240)
        if payload: p = p/Raw(payload)
        p.time = clk.step(gap)
        pkts.append(p)
    p = Ether(src=cm, dst=sm)/IP(src=cli, dst=srv, ttl=128)/TCP(sport=sport, dport=dport, flags="S", seq=cs - 1, window=64240); p.time = clk.step(gap); pkts.append(p)
    p = Ether(src=sm, dst=cm)/IP(src=srv, dst=cli, ttl=64)/TCP(sport=dport, dport=sport, flags="SA", seq=ss - 1, ack=cs, window=64240); p.time = clk.step(gap); pkts.append(p)
    P('c', "A")
    for d, pl in msgs:
        P(d, "PA", pl)
        if d == 'c': cs += len(pl)
        else: ss += len(pl)
        P('s' if d == 'c' else 'c', "A")
    P('c', "FA"); cs += 1
    P('s', "FA"); ss += 1
    P('c', "A")

# ---------- SMB / DCERPC builders ----------
def nbss(b): return b"\x00" + struct.pack(">I", len(b))[1:] + b
def uu(s): return uuid.UUID(s).bytes_le
NDR = uu("8a885d04-1ceb-11c9-9fe8-08002b104860") + struct.pack("<HH", 2, 0)
U = {
 "drsuapi": (uu("e3514235-4b06-11d1-ab04-00c04fc2dcd2"), 4, 0),
 "tsts_enum": (uu("88143fd0-c28d-4b2b-8fef-8d882f6a9390"), 1, 0),
 "tsts_sess": (uu("484809d6-4239-471b-b5bc-61df8c23ac48"), 1, 0),
 "tsts_legacy": (uu("5ca4a760-ebb1-11cf-8611-00a0245420ed"), 1, 0),
 "svcctl": (uu("367abb81-9844-35f1-ad32-98f038001003"), 2, 0),
 "srvsvc": (uu("4b324fc8-1670-01d3-1278-5a47bf6ee188"), 3, 0),
 "wkssvc": (uu("6bffd098-a112-3610-9833-46c3f87e345a"), 1, 0),
 "samr": (uu("12345778-1234-abcd-ef00-0123456789ac"), 1, 0),
 "epm": (uu("e1af8308-5d1f-11c9-91a4-08002b14a0fa"), 3, 0),
}
def rpc_bind(name, call_id=1, ptype=0x0b, auth=b""):
    u, ma, mi = U[name]
    body = struct.pack("<HHIB3x", 4280, 4280, 0, 1) + struct.pack("<HBx", 0, 1) + u + struct.pack("<HH", ma, mi) + NDR
    alen = len(auth)
    hdr = struct.pack("<BBBB4sHHI", 5, 0, ptype, 3, b"\x10\x00\x00\x00", 16 + len(body) + alen, max(0, alen - 8), call_id)
    return hdr + body + auth
def rpc_bind_ack(call_id=1):
    body = struct.pack("<HHI", 4280, 4280, 0x1234) + struct.pack("<H", 4) + b"\\PIPE\\\x00\x00" + struct.pack("<B3x", 1) + struct.pack("<HH", 0, 0) + NDR
    return struct.pack("<BBBB4sHHI", 5, 0, 0x0c, 3, b"\x10\x00\x00\x00", 16 + len(body), 0, call_id) + body
def rpc_req(opnum, stub, call_id=2, sealed=False):
    auth = b""
    if sealed:
        stub = rb(len(stub))                      # packet privacy: stub encrypted
        auth = struct.pack("<BBBBI", 9, 6, 0, 0, 0) + rb(16)   # sec_trailer: SPNEGO, PKT_PRIVACY
    hdr = struct.pack("<BBBB4sHHIIHH", 5, 0, 0, 3, b"\x10\x00\x00\x00", 24 + len(stub) + len(auth), max(0, len(auth) - 8), call_id, len(stub), 0, opnum)
    return hdr + stub + auth
def rpc_resp(stub, call_id=2):
    return struct.pack("<BBBB4sHHIIHBB", 5, 0, 2, 3, b"\x10\x00\x00\x00", 24 + len(stub), 0, call_id, len(stub), 0, 0, 0) + stub

def smb2(cmd, body, mid, resp=False, status=0, tree=1, sess=0x40000000001):
    hdr = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 1, status, cmd, 1, 1 if resp else 0, 0, mid, 0xfeff, tree, sess, b"\x00" * 16)
    return nbss(hdr + body)
def smb2_create(name, mid):
    n = name.encode("utf-16le")
    body = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x12019f, 0x80, 7, 1, 0x40, 0x78, len(n), 0, 0) + n
    return smb2(5, body, mid)
def smb2_create_resp(mid):
    body = struct.pack("<HBBI", 89, 0, 0, 1) + b"\x00" * 32 + struct.pack("<QQII", 0, 0, 0x80, 0) + rb(16) + struct.pack("<II", 0, 0)
    return smb2(5, body, mid, resp=True)
FID = rb(16)
def smb2_write(data, mid):
    body = struct.pack("<HHIQ16sIIHHI", 49, 0x70, len(data), 0, FID, 0, 0, 0, 0, 0) + data
    return smb2(9, body, mid)
def smb2_write_resp(n, mid):
    return smb2(9, struct.pack("<HHIIHH", 17, 0, n, 0, 0, 0), mid, resp=True)
def smb2_ioctl(data, mid):
    body = struct.pack("<HHI16sIIIIIIII", 57, 0, 0x0011c017, FID, 0x78, len(data), 0, 0, 0, 0, 1024, 1) + struct.pack("<I", 0) + data
    return smb2(0xb, body, mid)
def smb2_ioctl_resp(data, mid):
    body = struct.pack("<HHI16sIIIIII", 49, 0, 0x0011c017, FID, 0x70, 0, 0x70, len(data), 0, 0) + data
    return smb2(0xb, body, mid, resp=True)
def smb2_tree(path, mid):
    n = path.encode("utf-16le")
    return smb2(3, struct.pack("<HHHH", 9, 0, 0x48, len(n)) + n, mid)
def smb2_tree_resp(mid):
    return smb2(3, struct.pack("<HBBIII", 16, 2, 0, 0, 0, 0x1f01ff), mid, resp=True)

def rpc_over_pipe(server, pipe, iface, calls, sealed=False):
    """SMB2 tree connect IPC$, CREATE pipe, WRITE bind, IOCTL requests (opnum, stub_len)."""
    m = [('c', smb2_tree("\\\\%s\\IPC$" % server, 4)), ('s', smb2_tree_resp(4)),
         ('c', smb2_create(pipe, 5)), ('s', smb2_create_resp(5))]
    b = rpc_bind(iface, 1, auth=(struct.pack("<BBBBI", 9, 6 if sealed else 2, 0, 0, 0) + rb(40)) if sealed else b"")
    m += [('c', smb2_write(b, 6)), ('s', smb2_write_resp(len(b), 6)),
          ('c', smb2(8, struct.pack("<HBBIQ16sIIIHH", 49, 0x50, 0, 1024, 0, FID, 0, 0, 0, 0, 0) + b"\x00", 7)), ('s', smb2(8, struct.pack("<HBBII", 17, 0x50, 0, len(rpc_bind_ack()), 0) + rpc_bind_ack(), 7, resp=True))]
    mid = 8
    for op, n in calls:
        r = rpc_req(op, rb(n), call_id=mid, sealed=sealed)
        m += [('c', smb2_ioctl(r, mid)), ('s', smb2_ioctl_resp(rpc_resp(rb(64), mid), mid))]
        mid += 1
    return m
SMB2_NEG = smb2(0, struct.pack("<HHHHI16sQ", 36, 2, 1, 0, 0x7f, rb(16), 0) + struct.pack("<HH", 0x202, 0x210), 0)
def smb2_neg_resp(guid):
    return smb2(0, struct.pack("<HHHH16sIIIIQQHHI", 65, 1, 0x210, 0, guid, 7, 65536, 65536, 65536, 0, 0, 0x80, 0, 0), 0, resp=True)

# NTLMSSP
def ntlm_neg():
    return b"NTLMSSP\x00" + struct.pack("<II", 1, 0xe2088297) + b"\x00" * 16
def ntlm_chal(challenge):
    tinfo = struct.pack("<HH", 2, 8) + "LAB".encode("utf-16le") + b"\x00\x00" + struct.pack("<HH", 0, 0)
    return b"NTLMSSP\x00" + struct.pack("<IHHII", 2, 6, 6, 56, 0xe2898215) + challenge + b"\x00" * 8 + struct.pack("<HHI", len(tinfo), len(tinfo), 62) + b"\x06\x01\xb1\x1d\x00\x00\x00\x0f" + "LAB".encode("utf-16le") + tinfo
def ntlm_auth():
    return b"NTLMSSP\x00" + struct.pack("<I", 3) + rb(120)
def smb2_sess(blob, mid, resp=False, status=0):
    if resp:
        return smb2(1, struct.pack("<HHHH", 9, 0, 0x48, len(blob)) + blob, mid, resp=True, status=status)
    return smb2(1, struct.pack("<HBBIIHHQ", 25, 0, 1, 1, 0, 0x58, len(blob), 0) + blob, mid)
def smb1(cmd, words, data, resp=False, mid=1, status=0):
    flags = 0x98 if resp else 0x18
    hdr = b"\xffSMB" + struct.pack("<BIBH12sHHHH", cmd, status, flags, 0xc807, b"\x00" * 12, 0x0800, 0xfeff, 0, mid)
    return nbss(hdr + struct.pack("<B", len(words) // 2) + words + struct.pack("<H", len(data)) + data)

def forced_auth_smb2(challenge, guid):
    return [('c', SMB2_NEG), ('s', smb2_neg_resp(guid)),
            ('c', smb2_sess(ntlm_neg(), 1)), ('s', smb2_sess(ntlm_chal(challenge), 1, resp=True, status=0xc0000016)),
            ('c', smb2_sess(ntlm_auth(), 2)), ('s', smb2_sess(b"", 2, resp=True, status=0xc000006d))]
def forced_auth_smb1(challenge, guid):
    neg = smb1(0x72, b"", b"\x02NT LM 0.12\x00\x02SMB 2.002\x00")
    words = struct.pack("<HBHHIIIIQhB", 0x11 // 1 if False else 0, 3, 50, 1, 16644, 65536, 0, 0x8000f3fd, 0, 0, 0)
    negr = smb1(0x72, struct.pack("<HBHHIIII", 0, 3, 50, 1, 16644, 65536, 0, 0x8000f3fd) + struct.pack("<QhB", 0, 0, 0), guid + b"\x60\x00", resp=True)
    ss = smb1(0x73, struct.pack("<BBHHHHIHII", 0xff, 0, 0, 4356, 50, 0, 0, len(ntlm_neg()), 0, 0x800000d4), ntlm_neg())
    ssr = smb1(0x73, struct.pack("<BBHHH", 0xff, 0, 0, 0, len(ntlm_chal(challenge))), ntlm_chal(challenge), resp=True, status=0xc0000016)
    ss2 = smb1(0x73, struct.pack("<BBHHHHIHII", 0xff, 0, 0, 4356, 50, 0, 0, len(ntlm_auth()), 0, 0x800000d4), ntlm_auth())
    return [('c', neg), ('s', negr), ('c', ss), ('s', ssr), ('c', ss2), ('s', smb1(0x73, b"", b"", resp=True, status=0xc000006d))]

# SMB1 NT Trans / Trans2 (MS17-010 shape from metasploit ms17_010_eternalblue.rb send_big_trans2)
def nt_trans(function, total_data, data):
    param = b"\x00" * 30
    words = struct.pack("<BHIIIIIIIIBH", 1, 0, len(param), total_data, len(param), 0, len(param), 32 + 3 + 38 + 2 + 2, len(data), 32 + 3 + 38 + 2 + 2 + len(param), 1, function) + b"\x00\x00"
    return smb1(0xa0, words[:-2] + struct.pack("<H", 0), b"\x00" * 2 + param + data)
def trans2_secondary(data, disp):
    words = struct.pack("<HHHHHHHHH", 0, len(data), 0, 0, 0, len(data), 0x35, disp, 0xffff)
    return smb1(0x33, words, b"\x00" + data)
def trans2_find_first(name):
    n = name.encode("utf-16le") + b"\x00\x00"
    param = struct.pack("<HHHHI", 0x16, 1366, 6, 260, 0) + n
    words = struct.pack("<HHHHBBHIHHHHHBBH", len(param), 0, 10, 16644, 0, 0, 0, 0, 0, len(param), 68, 0, 68 + len(param), 1, 0, 1)
    return smb1(0x32, words, b"\x00\x00\x00" + param)

def http_get(host, uri, ua, extra=""):
    return ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\n%sConnection: close\r\n\r\n" % (uri, host, ua, extra)).encode()
def http_resp(body=b"ok", ctype="text/html"):
    return ("HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n" % (ctype, len(body))).encode() + body
def http_post(host, uri, ua, body):
    return ("POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (uri, host, ua, len(body), body)).encode()

# LDAP BER
def ber(tag, content):
    n = len(content)
    if n < 128: L = bytes([n])
    elif n < 256: L = b"\x81" + bytes([n])
    else: L = b"\x82" + struct.pack(">H", n)
    return bytes([tag]) + L + content
def ldap_search(msgid, base, filt, attrs):
    f = filt
    req = ber(0x04, base.encode()) + ber(0x0a, b"\x02") + ber(0x0a, b"\x00") + ber(0x02, b"\x00") + ber(0x02, b"\x00") + ber(0x01, b"\x00") + f + ber(0x30, b"".join(ber(0x04, a.encode()) for a in attrs))
    return ber(0x30, ber(0x02, bytes([msgid])) + ber(0x63, req))
def eq(attr, val): return ber(0xa3, ber(0x04, attr.encode()) + ber(0x04, val.encode()))
def AND(*fs): return ber(0xa0, b"".join(fs))
def present(attr): return ber(0x87, attr.encode())
def ldap_done(msgid): return ber(0x30, ber(0x02, bytes([msgid])) + ber(0x65, ber(0x0a, b"\x00") + ber(0x04, b"") + ber(0x04, b"")))
def ldap_bind(msgid):
    return ber(0x30, ber(0x02, bytes([msgid])) + ber(0x60, ber(0x02, b"\x03") + ber(0x04, b"") + ber(0xa3, ber(0x04, b"GSS-SPNEGO") + ber(0x04, rb(60)))))
def ldap_bind_resp(msgid): return ber(0x30, ber(0x02, bytes([msgid])) + ber(0x61, ber(0x0a, b"\x00") + ber(0x04, b"") + ber(0x04, b"")))

def save(name, pkts):
    pkts.sort(key=lambda p: p.time)
    wrpcap(os.path.join(OUT, name), pkts)
    print(name, len(pkts))

A, B, V, DC = "10.20.0.11", "10.20.0.12", "10.20.1.5", "10.20.1.2"

# 360 DCSync: drsuapi bind + DsBind(0) + DsGetNCChanges(3) over ncacn_ip_tcp, cleartext and sealed
p, c = [], Clock(EPOCH)
for i, sealed in enumerate([False, True]):
    session(p, c, A, DC, 50100 + i, 49667, [('c', rpc_bind("drsuapi", 1, auth=rb(48) if sealed else b"")), ('s', rpc_bind_ack(1)),
        ('c', rpc_req(0, rb(80), 2, sealed)), ('s', rpc_resp(rb(60), 2)),
        ('c', rpc_req(3, rb(200), 3, sealed)), ('s', rpc_resp(rb(900), 3))])
save("360.dcsync.attack.pcap", p)
p, c = [], Clock(EPOCH + 100)
session(p, c, B, DC, 50200, 49667, [('c', rpc_bind("drsuapi", 1)), ('s', rpc_bind_ack(1)), ('c', rpc_req(0, rb(80), 2)), ('s', rpc_resp(rb(60), 2)),
    ('c', rpc_req(12, rb(120), 3)), ('s', rpc_resp(rb(200), 3)), ('c', rpc_req(1, rb(20), 4)), ('s', rpc_resp(rb(20), 4))])   # DsCrackNames, DsUnbind
session(p, c, B, DC, 50201, 445, [('c', SMB2_NEG), ('s', smb2_neg_resp(rb(16)))] + rpc_over_pipe("DC", "srvsvc", "srvsvc", [(15, 80), (3, 60)]))  # opnum 3 on srvsvc
session(p, c, B, DC, 50202, 135, [('c', rpc_bind("epm", 1)), ('s', rpc_bind_ack(1)), ('c', rpc_req(3, rb(80) + U["drsuapi"][0] + rb(40), 2)), ('s', rpc_resp(rb(100), 2))])  # EPM map for drsuapi
save("360.dcsync.benign.pcap", p)

# 361 remote session discovery (quser/qwinsta): TermSrvEnumeration over \pipe\LSM_API_service, LegacyAPI over Ctx_WinStation_API_service
p, c = [], Clock(EPOCH)
session(p, c, A, V, 50300, 445, [('c', SMB2_NEG), ('s', smb2_neg_resp(rb(16)))] + rpc_over_pipe("WS5", "LSM_API_service", "tsts_enum", [(0, 40), (5, 40), (2, 40)]))
session(p, c, A, V, 50301, 445, [('c', SMB2_NEG), ('s', smb2_neg_resp(rb(16)))] + rpc_over_pipe("WS5", "Ctx_WinStation_API_service", "tsts_legacy", [(0, 40), (1, 60)], sealed=True))
save("361.session_enum.attack.pcap", p)
p, c = [], Clock(EPOCH + 100)
session(p, c, B, V, 50310, 445, [('c', SMB2_NEG), ('s', smb2_neg_resp(rb(16)))] + rpc_over_pipe("WS5", "srvsvc", "srvsvc", [(12, 60), (15, 60)]))   # NetSessionEnum, NetShareEnumAll
session(p, c, B, V, 50311, 445, [('c', SMB2_NEG), ('s', smb2_neg_resp(rb(16)))] + rpc_over_pipe("WS5", "wkssvc", "wkssvc", [(0, 40), (2, 40)]))
save("361.session_enum.benign.pcap", p)

# 362 forced authentication to an impacket-default capture server (challenge 'AAAAAAAA', GUID 'A'*16)
p, c = [], Clock(EPOCH)
session(p, c, V, A, 50400, 445, forced_auth_smb2(b"A" * 8, b"A" * 16))
session(p, c, V, A, 50401, 139, forced_auth_smb1(b"A" * 8, b"A" * 16))
save("362.forced_auth.attack.pcap", p)
p, c = [], Clock(EPOCH + 100)
for i in range(3):
    session(p, c, V, DC, 50410 + i, 445, forced_auth_smb2(rb(8), rb(16))[:5] + [('s', smb2_sess(b"\xa1\x07\x30\x05\xa0\x03\x0a\x01\x00", 2, resp=True))])
session(p, c, V, DC, 50415, 139, forced_auth_smb1(rb(8), rb(16)))
session(p, c, V, DC, 50416, 80, [('c', http_get("intranet", "/", "Mozilla/5.0", "Authorization: NTLM TlRMTVNTUAABAAAA\r\n")), ('s', http_resp(b"AAAAAAAAAAAAAAAAAAAAAAAA"))])
save("362.forced_auth.benign.pcap", p)

# 363 wget fetching an executable or script (T1204.001 malicious link)
p, c = [], Clock(EPOCH)
for i, uri in enumerate(["/files/invoice.exe", "/dl/update.sh?id=7", "/x/payload.ps1", "/a/stage.elf"]):
    session(p, c, V, A, 50500 + i, 80, [('c', http_get(A, uri, "Wget/1.20.3 (linux-gnu)")), ('s', http_resp(b"MZ" + rb(300), "application/octet-stream"))])
save("363.wget_exec.attack.pcap", p)
p, c = [], Clock(EPOCH + 100)
for i, (uri, ua) in enumerate([("/index.html", "Wget/1.20.3 (linux-gnu)"), ("/pub/data.tar.gz", "Wget/1.21.2"), ("/setup.exe", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"),
                              ("/robots.txt", "Wget/1.20.3 (linux-gnu)"), ("/doc/exec.sh.txt", "Wget/1.20.3 (linux-gnu)"), ("/install.sh", "curl/7.68.0")]):
    session(p, c, B, V, 50510 + i, 80, [('c', http_get(V, uri, ua)), ('s', http_resp(b"hello"))])
save("363.wget_exec.benign.pcap", p)

# 364 vsftpd 2.3.4 backdoor trigger (USER ending ':)'), 365 ProFTPD mod_copy (SITE CPFR / CPTO)
def ftp_s(lines): return [(d, (l + "\r\n").encode()) for d, l in lines]
p, c = [], Clock(EPOCH)
session(p, c, A, V, 50600, 21, ftp_s([('s', "220 (vsFTPd 2.3.4)"), ('c', "USER k3Rd:)"), ('s', "331 Please specify the password."), ('c', "PASS x7")]))
save("364.vsftpd_backdoor.attack.pcap", p)
p, c = [], Clock(EPOCH)
session(p, c, A, V, 50610, 21, ftp_s([('s', "220 ProFTPD 1.3.5 Server"), ('c', "SITE CPFR /proc/self/cmdline"), ('s', "350 File or directory exists, ready for destination name"),
    ('c', "SITE CPTO /tmp/.<?php passthru($_GET['a']);?>"), ('s', "250 Copy successful"), ('c', "SITE CPFR /tmp/.<?php passthru($_GET['a']);?>"), ('s', "350 ok"), ('c', "SITE CPTO /var/www/x.php"), ('s', "250 Copy successful")]))
save("365.proftpd_modcopy.attack.pcap", p)
p, c = [], Clock(EPOCH + 100)
session(p, c, B, V, 50620, 21, ftp_s([('s', "220 ProFTPD Server"), ('c', "USER alice"), ('s', "331 Password required"), ('c', "PASS :)smile:)"), ('s', "230 ok"),
    ('c', "SITE CHMOD 644 a.txt"), ('s', "200 ok"), ('c', "SITE HELP"), ('s', "214 CHMOD CPFR CPTO"), ('c', "CWD /pub"), ('s', "250 ok"), ('c', "RETR cpfr.txt"), ('s', "150 ok"), ('c', "QUIT"), ('s', "221 bye")]))
session(p, c, B, V, 50621, 21, ftp_s([('s', "220 (vsFTPd 3.0.3)"), ('c', "USER anonymous"), ('s', "331 ok"), ('c', "PASS guest@"), ('s', "230 ok"), ('c', "QUIT"), ('s', "221 bye")]))
save("364_365.ftp.benign.pcap", p)

# 366 EternalBlue (MS17-010): SMB1 NT Trans function 0 with oversized TotalDataCount, then Trans2 Secondary fragments
p, c = [], Clock(EPOCH)
fea = b"\x00" * 4 + rb(900)
m = [('c', smb1(0x72, b"", b"\x02NT LM 0.12\x00")), ('s', smb1(0x72, struct.pack("<H", 0), b"", resp=True)),
     ('c', smb1(0x75, struct.pack("<BBHHH", 0xff, 0, 0, 0, 1), b"\x00\\\\10.20.1.5\\IPC$\x00?????\x00")), ('s', smb1(0x75, b"", b"", resp=True)),
     ('c', nt_trans(0, 0x10fe8, fea)), ('s', smb1(0xa0, b"", b"", resp=True))]
for k in range(4):
    m.append(('c', trans2_secondary(rb(900), 900 * (k + 1))))
session(p, c, A, V, 50700, 445, m)
save("366.eternalblue.attack.pcap", p)
p, c = [], Clock(EPOCH + 100)
session(p, c, B, V, 50710, 445, [('c', smb1(0x72, b"", b"\x02NT LM 0.12\x00")), ('s', smb1(0x72, struct.pack("<H", 0), b"", resp=True)),
    ('c', trans2_find_first("\\docs\\*")), ('s', smb1(0x32, b"", b"", resp=True)),
    ('c', nt_trans(4, 0, b"")), ('s', smb1(0xa0, b"", b"", resp=True)),          # NT_TRANSACT_NOTIFY_CHANGE
    ('c', nt_trans(1, 0x20000, rb(600))), ('s', smb1(0xa0, b"", b"", resp=True))])   # NT_TRANSACT_CREATE with large data
save("366.eternalblue.benign.pcap", p)

# 367 trusted-domain discovery over LDAP (dsquery * -filter "(objectClass=trustedDomain)")
p, c = [], Clock(EPOCH)
session(p, c, A, DC, 50800, 389, [('c', ldap_search(1, "DC=lab,DC=local", eq("objectClass", "trustedDomain"), ["trustPartner", "trustDirection", "trustType", "flatName"])), ('s', ldap_done(1))])
session(p, c, A, DC, 50801, 3268, [('c', ldap_search(2, "", AND(eq("objectCategory", "TrustedDomain"), present("trustPartner")), ["cn"])), ('s', ldap_done(2))])
save("367.ldap_trust.attack.pcap", p)
p, c = [], Clock(EPOCH + 100)
session(p, c, B, DC, 50810, 389, [('c', ldap_bind(1)), ('s', ldap_bind_resp(1)),
    ('c', ldap_search(2, "DC=lab,DC=local", eq("objectClass", "user"), ["sAMAccountName"])), ('s', ldap_done(2)),
    ('c', ldap_search(3, "DC=lab,DC=local", eq("objectClass", "domain"), ["name"])), ('s', ldap_done(3)),
    ('c', ldap_search(4, "DC=lab,DC=local", eq("cn", "trustedDomainAdmins"), ["member"])), ('s', ldap_done(4)),
    ('c', ldap_search(5, "", present("objectClass"), ["trustedDomain", "namingContexts"])), ('s', ldap_done(5))])
save("367.ldap_trust.benign.pcap", p)

# 368 PsExec service binary / pipes (PSEXESVC), 369 remote service creation over SVCCTL
p, c = [], Clock(EPOCH)
m = [('c', SMB2_NEG), ('s', smb2_neg_resp(rb(16))), ('c', smb2_tree("\\\\WS5\\ADMIN$", 2)), ('s', smb2_tree_resp(2)),
     ('c', smb2_create("PSEXESVC.exe", 3)), ('s', smb2_create_resp(3)), ('c', smb2_write(b"MZ" + rb(800), 4)), ('s', smb2_write_resp(802, 4))]
m += rpc_over_pipe("WS5", "svcctl", "svcctl", [(15, 60), (12, 220), (19, 20)])
m += [('c', smb2_create("PSEXESVC-WS1-4120-stdin", 20)), ('s', smb2_create_resp(20))]
session(p, c, A, V, 50900, 445, m)
save("368_369.psexec.attack.pcap", p)
p, c = [], Clock(EPOCH)
session(p, c, A, V, 50910, 445, [('c', SMB2_NEG), ('s', smb2_neg_resp(rb(16))), ('c', smb2_tree("\\\\WS5\\ADMIN$", 2)), ('s', smb2_tree_resp(2)),
     ('c', smb2_create("Xq7rTz.exe", 3)), ('s', smb2_create_resp(3))] + rpc_over_pipe("WS5", "svcctl", "svcctl", [(15, 60), (12, 220), (19, 20)], sealed=True))
save("369.svc_create_renamed.attack.pcap", p)
p, c = [], Clock(EPOCH + 100)
session(p, c, B, V, 50920, 445, [('c', SMB2_NEG), ('s', smb2_neg_resp(rb(16))), ('c', smb2_tree("\\\\FS1\\share", 2)), ('s', smb2_tree_resp(2)),
     ('c', smb2_create("tools\\psexec-notes.txt", 3)), ('s', smb2_create_resp(3)), ('c', smb2_create("setup.exe", 4)), ('s', smb2_create_resp(4))]
     + rpc_over_pipe("WS5", "svcctl", "svcctl", [(15, 60), (14, 60), (16, 60), (6, 20), (0, 20)]))   # OpenSCManager, EnumServicesStatus, OpenService, QueryServiceStatus, Close
session(p, c, B, V, 50921, 445, [('c', SMB2_NEG), ('s', smb2_neg_resp(rb(16)))] + rpc_over_pipe("WS5", "samr", "samr", [(64, 40), (12, 80)]))   # opnum 12 on samr
save("368_369.psexec.benign.pcap", p)

# 370 Hydra User-Agent, 371 login brute force rate (distinct passwords)
p, c = [], Clock(EPOCH)
for i in range(16):
    session(p, c, A, V, 51000 + i, 80, [('c', http_post(V, "/login.php", "Mozilla/5.0 (Hydra)", "username=admin&password=pw%03d&Login=Login" % i)), ('s', http_resp(b"Login failed"))], gap=0.01)
for i in range(4):
    session(p, c, A, V, 51020 + i, 80, [('c', http_get(V, "/admin/", "Mozilla/4.0 (Hydra)", "Authorization: Basic YWRtaW46cHc%03d\r\n" % i)), ('s', http_resp(b"401"))], gap=0.01)
save("370.hydra_ua.attack.pcap", p)
p, c = [], Clock(EPOCH)
for i in range(16):
    session(p, c, A, V, 51100 + i, 80, [('c', http_post(V, "/login.php", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "username=admin&password=guess%03d&Login=Login" % i)), ('s', http_resp(b"Login failed"))], gap=0.01)
save("371.http_bruteforce_customua.attack.pcap", p)
p, c = [], Clock(EPOCH + 100)
for i, pw in enumerate(["wrongpass", "Corr3ct!", "Corr3ct!"]):
    session(p, c, B, V, 51200 + i, 80, [('c', http_post(V, "/login.php", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/120.0", "username=bob&password=%s&Login=Login" % pw)), ('s', http_resp(b"welcome"))], gap=0.5)
for i in range(15):
    session(p, c, B, V, 51210 + i, 80, [('c', http_get(V, "/cam/snapshot.cgi?user=admin&pwd=camera1", "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0")), ('s', http_resp(b"jpg"))], gap=0.2)
session(p, c, B, V, 51230, 80, [('c', http_get(V, "/search?q=hydra+plant", "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0")), ('s', http_resp(b"hydra"))])
save("370_371.http_login.benign.pcap", p)
