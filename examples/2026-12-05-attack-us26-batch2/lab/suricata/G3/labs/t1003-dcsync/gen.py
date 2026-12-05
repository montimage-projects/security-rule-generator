"""Crafted (synthetic) trace generator for the suricata-G3 labs of issue #91 batch 2.

Standard library only; runs inside cyberlab craft (tools image, no network). Writes inert
protocol traces that carry only the on-the-wire markers the rules key on: SMB1/SMB2 headers,
DCERPC bind/request headers with interface UUIDs and opnums, NTLMSSP message types, LDAP BER
search filters. No exploit payload, shellcode or real credential material is written: every
stub, data block and NTLM response is deterministic filler.

Usage: python3 gen.py <trace-name>   (writes $OUT)
"""
import os
import struct
import sys
import uuid
from pathlib import Path

sys.path.insert(0, "/cyberlab")
import craft_pcap as cp  # noqa: E402

FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
MSS = 1448


def ip4(s):
    return bytes(int(x) for x in s.split("."))


class Trace:
    def __init__(self):
        self.pkts = []
        self.ident = 1

    def write(self, path, start=1_733_400_000.0):
        cp.write_pcap(Path(path), self.pkts, start)


class Sess:
    """One TCP session with correct sequence numbers, handshake and FIN exchange."""

    def __init__(self, tr, cli, srv, cport, sport):
        self.tr, self.cli, self.srv = tr, ip4(cli), ip4(srv)
        self.cport, self.sport = cport, sport
        self.cmac = bytes([2, 0, 0]) + self.cli[1:]
        self.smac = bytes([2, 0, 1]) + self.srv[1:]
        self.seq = {"c": (cport * 7919) & 0xFFFFFFFF, "s": (sport * 104729 + cport) & 0xFFFFFFFF}

    def seg(self, side, flags, data=b""):
        a, b = (self.cli, self.srv) if side == "c" else (self.srv, self.cli)
        pa, pb = (self.cport, self.sport) if side == "c" else (self.sport, self.cport)
        ma, mb = (self.cmac, self.smac) if side == "c" else (self.smac, self.cmac)
        other = "s" if side == "c" else "c"
        ack = self.seq[other] if flags & ACK else 0
        body = cp.tcp(a, b, pa, pb, self.seq[side], ack, flags, data)
        self.seq[side] = (self.seq[side] + len(data) + (1 if flags & (SYN | FIN) else 0)) & 0xFFFFFFFF
        self.tr.ident += 1
        self.tr.pkts.append(cp.ethernet(ma, mb, 0x0800, cp.ipv4(a, b, 6, body, self.tr.ident)))

    def open(self):
        self.seg("c", SYN)
        self.seg("s", SYN | ACK)
        self.seg("c", ACK)
        return self

    def send(self, side, data):
        for i in range(0, len(data), MSS):
            self.seg(side, PSH | ACK, data[i:i + MSS])
        self.seg("s" if side == "c" else "c", ACK)

    def c(self, data):
        self.send("c", data)

    def s(self, data):
        self.send("s", data)

    def close(self):
        self.seg("c", FIN | ACK)
        self.seg("s", FIN | ACK)
        self.seg("c", ACK)


def nbss(p):
    return b"\x00" + struct.pack(">I", len(p))[1:] + p


def u16(s):
    return s.encode("utf-16-le")


def ule(s):
    return uuid.UUID(s).bytes_le


# ---------------------------------------------------------------- ASN.1 / SPNEGO / NTLMSSP
def der(tag, body):
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    elif n < 0x100:
        ln = b"\x81" + bytes([n])
    else:
        ln = b"\x82" + struct.pack(">H", n)
    return bytes([tag]) + ln + body


OID_SPNEGO = b"\x06\x06\x2b\x06\x01\x05\x05\x02"
OID_NTLM = b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"
NTLM_FLAGS = 0xE2088297


def ntlm_negotiate():
    return b"NTLMSSP\x00" + struct.pack("<II", 1, NTLM_FLAGS) + b"\x00" * 16 + b"\x0a\x00\x63\x45\x00\x00\x00\x0f"


def ntlm_challenge(target="LAB"):
    tn = u16(target)
    info = struct.pack("<HH", 2, len(tn)) + tn + struct.pack("<HH", 0, 0)
    off = 56
    return (b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", len(tn), len(tn), off)
            + struct.pack("<I", NTLM_FLAGS) + bytes(range(0x11, 0x19)) + b"\x00" * 8
            + struct.pack("<HHI", len(info), len(info), off + len(tn)) + b"\x0a\x00\x63\x45\x00\x00\x00\x0f"
            + tn + info)


def ntlm_auth(user="alice", domain="LAB", ws="WS01"):
    # Lab filler only: the NT response is a fixed pattern, not derived from any password.
    lm = b"\x00" * 24
    nt = b"\xaa" * 16 + b"\x01\x01\x00\x00\x00\x00\x00\x00" + b"\x00" * 8 + b"\xbb" * 8 + b"\x00" * 8
    d, u, w, k = u16(domain), u16(user), u16(ws), b"\x00" * 16
    off = 88
    fields = []
    payload = b""
    for item in (lm, nt, d, u, w, k):
        fields.append(struct.pack("<HHI", len(item), len(item), off + len(payload)))
        payload += item
    return (b"NTLMSSP\x00" + struct.pack("<I", 3) + b"".join(fields[:5]) + fields[5]
            + struct.pack("<I", NTLM_FLAGS) + b"\x0a\x00\x63\x45\x00\x00\x00\x0f" + b"\x00" * 16 + payload)


def spnego_init(tok):
    mech = der(0xA0, der(0x30, OID_NTLM))
    return der(0x60, OID_SPNEGO + der(0xA0, der(0x30, mech + der(0xA2, der(0x04, tok)))))


def spnego_resp(tok=None, state=None, mech=False):
    body = b""
    if state is not None:
        body += der(0xA0, der(0x0A, bytes([state])))
    if mech:
        body += der(0xA1, OID_NTLM)
    if tok is not None:
        body += der(0xA2, der(0x04, tok))
    return der(0xA1, der(0x30, body))


# ---------------------------------------------------------------- SMB2
class SMB2:
    def __init__(self, s, sess_id=0x0000100000000049):
        self.s, self.mid, self.sid, self.tid = s, 0, sess_id, 0

    def hdr(self, cmd, resp, status=0, tid=None, sid=None):
        flags = 1 if resp else 0
        return (b"\xfeSMB" + struct.pack("<HHIHHIIQII", 64, 1, status, cmd, 1, flags, 0, self.mid, 0xFEFF,
                                         self.tid if tid is None else tid)
                + struct.pack("<Q", self.sid if sid is None else sid) + b"\x00" * 16)

    def x(self, cmd, req, resp, status=0, sid_req=None):
        self.s.c(nbss(self.hdr(cmd, False, sid=sid_req) + req))
        self.s.s(nbss(self.hdr(cmd, True, status) + resp))
        self.mid += 1

    def negotiate(self):
        req = struct.pack("<HHHHI16sQ", 36, 4, 1, 0, 0x7F, b"\x11" * 16, 0) + struct.pack("<4H", 0x0202, 0x0210, 0x0300, 0x0302)
        blob = spnego_init(b"")  # mechTypes hint (SPNEGO NegTokenInit2 is longer; the type matters, not the hints)
        resp = struct.pack("<HHHH16sIIIIQQHHI", 65, 1, 0x0210, 0, b"\x22" * 16, 0x7, 8388608, 8388608, 8388608, 0, 0, 128, len(blob), 0) + blob
        self.x(0, req, resp, sid_req=0)

    def session_setup(self, user="alice", domain="LAB", final_status=0):
        def req(blob):
            return struct.pack("<HBBIIHHQ", 25, 0, 1, 1, 0, 88, len(blob), 0) + blob

        def resp(blob):
            return struct.pack("<HHHH", 9, 0, 72, len(blob)) + blob
        sid = self.sid
        self.sid = 0
        self.s.c(nbss(self.hdr(1, False) + req(spnego_init(ntlm_negotiate()))))
        self.sid = sid
        self.s.s(nbss(self.hdr(1, True, 0xC0000016) + resp(spnego_resp(ntlm_challenge(), 1, True))))
        self.mid += 1
        self.x(1, req(spnego_resp(ntlm_auth(user, domain))), resp(spnego_resp(None, 0 if final_status == 0 else 2)), final_status)

    def tree(self, path, tid, pipe=False, status=0):
        p = u16(path)
        self.tid = 0
        self.s.c(nbss(self.hdr(3, False) + struct.pack("<HHHH", 9, 0, 72, len(p)) + p))
        self.tid = tid
        self.s.s(nbss(self.hdr(3, True, status) + struct.pack("<HBBIII", 16, 2 if pipe else 1, 0, 0, 0, 0x1F01FF)))
        self.mid += 1

    def create(self, name, fid, disposition=1, status=0):
        n = u16(name)
        req = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x0012019F, 0x80, 7, disposition, 0x40, 120, len(n), 0, 0) + n
        resp = struct.pack("<HBBIQQQQQQII16sII", 89, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x80, 0, fid, 0, 0)
        if status:
            resp = struct.pack("<HBBI", 9, 0, 0, 0) + b"\x00"
        self.x(5, req, resp, status)

    def write(self, fid, data):
        self.x(9, struct.pack("<HHIQ16sIIHHI", 49, 112, len(data), 0, fid, 0, 0, 0, 0, 0) + data,
               struct.pack("<HHIIHH", 17, 0, len(data), 0, 0, 0))

    def read(self, fid, data):
        self.x(8, struct.pack("<HBBIQ16sIIIHH", 49, 0x50, 0, 4280, 0, fid, 0, 0, 0, 0, 0) + b"\x00",
               struct.pack("<HBBIII", 17, 80, 0, len(data), 0, 0) + data)

    def transceive(self, fid, data, out):
        self.x(11, struct.pack("<HHI16sIIIIIIII", 57, 0, 0x0011C017, fid, 120, len(data), 0, 120, 0, 4280, 1, 0) + data,
               struct.pack("<HHI16sIIIIII", 49, 0, 0x0011C017, fid, 112, 0, 112, len(out), 0, 0) + out)

    def close(self, fid):
        self.x(6, struct.pack("<HHI16s", 24, 0, 0, fid), struct.pack("<HHIQQQQQQI", 60, 0, 0, 0, 0, 0, 0, 0, 0, 0))

    def tree_disconnect(self):
        self.x(4, struct.pack("<HH", 4, 0), struct.pack("<HH", 4, 0))

    def logoff(self):
        self.x(2, struct.pack("<HH", 4, 0), struct.pack("<HH", 4, 0))


def fid(n):
    return struct.pack("<QQ", n, 0xFFFFFFFF00000000 | n)


# ---------------------------------------------------------------- DCERPC (connection-oriented)
NDR = ule("8a885d04-1ceb-11c9-9fe8-08002b104860") + struct.pack("<I", 2)


def dce_hdr(ptype, body, call_id, auth=b""):
    flen = 16 + len(body) + len(auth)
    alen = len(auth) - 8 if auth else 0
    return struct.pack("<BBBB4sHHI", 5, 0, ptype, 3, b"\x10\x00\x00\x00", flen, alen, call_id) + body + auth


def sec_trailer(token, level=6, pad=0):
    return struct.pack("<BBBBI", 10, level, pad, 0, 0) + token


def dce_bind(iface, vmaj, vmin, call_id=1, auth=b""):
    body = struct.pack("<HHI", 4280, 4280, 0) + struct.pack("<BBH", 1, 0, 0) + struct.pack("<HBB", 0, 1, 0) + ule(iface) + struct.pack("<HH", vmaj, vmin) + NDR
    return dce_hdr(11, body, call_id, auth)


def dce_bind_ack(secaddr, call_id=1, auth=b""):
    sa = secaddr.encode() + b"\x00"
    body = struct.pack("<HHI", 4280, 4280, 0x1234) + struct.pack("<H", len(sa)) + sa
    body += b"\x00" * ((4 - (len(body) % 4)) % 4)
    body += struct.pack("<BBH", 1, 0, 0) + struct.pack("<HH", 0, 0) + NDR
    return dce_hdr(12, body, call_id, auth)


def dce_auth3(call_id=1, token=b""):
    return dce_hdr(16, b"\x00\x00\x00\x00", call_id, sec_trailer(token))


def dce_req(opnum, stub, call_id, auth=False):
    body = struct.pack("<IHH", len(stub), 0, opnum) + stub
    if auth:
        pad = (16 - len(stub) % 16) % 16
        body += b"\x00" * pad
        return dce_hdr(0, body, call_id, sec_trailer(b"\x01\x00\x00\x00" + b"\xcc" * 8 + struct.pack("<I", call_id), 6, pad))
    return dce_hdr(0, body, call_id)


def dce_resp(stub, call_id, auth=False):
    body = struct.pack("<IHBB", len(stub), 0, 0, 0) + stub
    if auth:
        pad = (16 - len(stub) % 16) % 16
        body += b"\x00" * pad
        return dce_hdr(2, body, call_id, sec_trailer(b"\x01\x00\x00\x00" + b"\xdd" * 8 + struct.pack("<I", call_id), 6, pad))
    return dce_hdr(2, body, call_id)


def ndr_str(s, ref=0x00020000):
    w = u16(s) + b"\x00\x00"
    n = len(s) + 1
    b = struct.pack("<IIII", ref, n, 0, n) + w
    return b + b"\x00" * ((4 - len(b) % 4) % 4)


def ndr_str_noptr(s):
    w = u16(s) + b"\x00\x00"
    n = len(s) + 1
    b = struct.pack("<III", n, 0, n) + w
    return b + b"\x00" * ((4 - len(b) % 4) % 4)


HANDLE = b"\x00" * 4 + bytes(range(1, 17))


def pipe_rpc(smb, pipe, f, iface, vmaj, vmin, calls, secaddr=None):
    """Open a named pipe over SMB2 and run a DCERPC bind plus calls [(opnum, stub, resp_stub)]."""
    smb.create(pipe, f)
    smb.write(f, dce_bind(iface, vmaj, vmin, 1))
    smb.read(f, dce_bind_ack(secaddr or ("\\PIPE\\" + pipe), 1))
    cid = 2
    for opnum, stub, rstub in calls:
        smb.transceive(f, dce_req(opnum, stub, cid), dce_resp(rstub, cid))
        cid += 1
    smb.close(f)


def smb2_session(tr, cli, srv, cport, user="alice", domain="LAB", final_status=0):
    s = Sess(tr, cli, srv, cport, 445).open()
    smb = SMB2(s)
    smb.negotiate()
    smb.session_setup(user, domain, final_status)
    return s, smb


# ---------------------------------------------------------------- SMB1
class SMB1:
    def __init__(self, s):
        self.s, self.uid, self.tid, self.mid = s, 0, 0, 1

    def hdr(self, cmd, status=0, flags=0x18, flags2=0xC807, mid=None, tid=None):
        return (b"\xffSMB" + struct.pack("<BIBHH8sHHHHH", cmd, status, flags, flags2, 0, b"\x00" * 8, 0,
                                         self.tid if tid is None else tid, 0xFEFF, self.uid, self.mid if mid is None else mid))

    def req(self, cmd, words, data, **kw):
        return nbss(self.hdr(cmd, **kw) + bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data)

    def resp(self, cmd, words, data, status=0, **kw):
        return nbss(self.hdr(cmd, status, flags=0x98, **kw) + bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data)

    def negotiate(self):
        self.s.c(self.req(0x72, b"", b"\x02NT LM 0.12\x00\x02SMB 2.002\x00"))
        words = struct.pack("<HBHHIIIIQhB", 0, 3, 50, 1, 16644, 65536, 0, 0x8001F3FD, 0, 0, 0)
        self.s.s(self.resp(0x72, words, b"\x33" * 16 + spnego_init(b"")))
        self.mid += 1

    def session_setup(self, user="alice", domain="LAB", final_status=0):
        def r(blob):
            return struct.pack("<BBHHHHIHII", 0xFF, 0, 0, 16644, 50, 0, 0, len(blob), 0, 0x8000C044), blob + b"\x00\x00\x00\x00"
        w, d = r(spnego_init(ntlm_negotiate()))
        self.s.c(self.req(0x73, w, d))
        blob = spnego_resp(ntlm_challenge(), 1, True)
        self.uid = 2048
        self.s.s(self.resp(0x73, struct.pack("<BBHHH", 0xFF, 0, 0, 0, len(blob)), blob, 0xC0000016))
        self.mid += 1
        w, d = r(spnego_resp(ntlm_auth(user, domain)))
        self.s.c(self.req(0x73, w, d))
        blob = spnego_resp(None, 0 if final_status == 0 else 2)
        self.s.s(self.resp(0x73, struct.pack("<BBHHH", 0xFF, 0, 0, 0, len(blob)), blob, final_status))
        self.mid += 1

    def tree(self, path, tid=2049):
        self.s.c(self.req(0x75, struct.pack("<BBHHH", 0xFF, 0, 0, 0x08, 1), b"\x00" + path.encode() + b"\x00?????\x00", flags2=0x4807))
        self.tid = tid
        self.s.s(self.resp(0x75, struct.pack("<BBHHII", 0xFF, 0, 0, 1, 0x1F01FF, 0), b"IPC\x00\x00\x00"))
        self.mid += 1


# ---------------------------------------------------------------- LDAP (BER)
def ber_int(n):
    return der(0x02, bytes([n]) if n < 0x80 else struct.pack(">H", n))


def ldap_msg(mid, op):
    return der(0x30, ber_int(mid) + op)


def ldap_simple_bind(dn, pw):
    return der(0x60, ber_int(3) + der(0x04, dn.encode()) + der(0x80, pw.encode()))


def ldap_bind_resp():
    return der(0x61, der(0x0A, b"\x00") + der(0x04, b"") + der(0x04, b""))


def f_eq(attr, val):
    return der(0xA3, der(0x04, attr.encode()) + der(0x04, val.encode()))


def f_and(*fs):
    return der(0xA0, b"".join(fs))


def ldap_search(base, filt, attrs):
    return der(0x63, der(0x04, base.encode()) + der(0x0A, b"\x02") + der(0x0A, b"\x00") + ber_int(0) + ber_int(0)
               + der(0x01, b"\x00") + filt + der(0x30, b"".join(der(0x04, a.encode()) for a in attrs)))


def ldap_entry(dn, attrs):
    return der(0x64, der(0x04, dn.encode()) + der(0x30, b"".join(
        der(0x30, der(0x04, k.encode()) + der(0x31, b"".join(der(0x04, v.encode()) for v in vs))) for k, vs in attrs)))


def ldap_done():
    return der(0x65, der(0x0A, b"\x00") + der(0x04, b"") + der(0x04, b""))


# ================================================================ traces
CLIENT, DC, SRV, EXT = "10.0.0.15", "10.0.0.10", "10.0.0.20", "198.51.100.66"


def t_dcsync(tr, benign=False):
    # 1. endpoint mapper lookup (ept_map, opnum 3) for drsuapi on TCP 135
    s = Sess(tr, CLIENT, DC, 50110, 135).open()
    s.c(dce_bind("e1af8308-5d1f-11c9-91a4-08002b14a0fa", 3, 0, 1))
    s.s(dce_bind_ack("135", 1))
    s.c(dce_req(3, b"\x00" * 20 + ule("e3514235-4b06-11d1-ab04-00c04fc2dcd2") + b"\x00" * 40, 2))
    s.s(dce_resp(b"\x00" * 20 + struct.pack(">H", 49667) + b"\x00" * 30, 2))
    s.close()
    # 2. drsuapi on the dynamic port, NTLMSSP packet privacy (stub bytes are opaque filler)
    s = Sess(tr, CLIENT, DC, 50111, 49667).open()
    s.c(dce_bind("e3514235-4b06-11d1-ab04-00c04fc2dcd2", 4, 0, 1, sec_trailer(ntlm_negotiate())))
    s.s(dce_bind_ack("49667", 1, sec_trailer(ntlm_challenge())))
    s.c(dce_auth3(1, ntlm_auth()))
    calls = [(0, 44), (12, 120)] if benign else [(0, 44), (16, 40), (12, 120), (3, 160), (3, 160), (1, 20)]
    cid = 2
    for opnum, n in calls:
        s.c(dce_req(opnum, bytes((cid * 31 + i) & 0xFF for i in range(n)), cid, auth=True))
        s.s(dce_resp(bytes((cid * 17 + i) & 0xFF for i in range(n + 64)), cid, auth=True))
        cid += 1
    s.close()


def t_qwinsta(tr, variant):
    s, smb = smb2_session(tr, CLIENT, SRV, 50120)
    smb.tree("\\\\10.0.0.20\\IPC$", 1, pipe=True)
    if variant == "legacy":
        pipe_rpc(smb, "Ctx_WinStation_API_service", fid(7), "5ca4a760-ebb1-11cf-8611-00a0245420ed", 1, 0,
                 [(0, b"\x00\x00\x02\x00" + b"\x00" * 4, HANDLE + b"\x00" * 4),            # RpcWinStationOpenServer
                  (3, HANDLE + b"\x00" * 24, b"\x00\x00\x02\x00" + b"\x02\x00\x00\x00" + b"\x00" * 40),  # RpcWinStationEnumerate
                  (1, HANDLE, HANDLE)])                                                         # RpcWinStationCloseServer
    elif variant == "lsm":
        pipe_rpc(smb, "LSM_API_service", fid(8), "88143fd0-c28d-4b2b-8fef-8d882f6a9390", 1, 0,
                 [(0, b"", HANDLE + b"\x00" * 4),                                              # RpcOpenEnum
                  (5, HANDLE + b"\x01\x00\x00\x00", b"\x00\x00\x02\x00" + b"\x01\x00\x00\x00" + b"\x00" * 60),  # RpcGetEnumResult
                  (1, HANDLE, HANDLE)])                                                        # RpcCloseEnum
    else:  # benign: net view \\host and net use: srvsvc NetrShareEnum, wkssvc NetrWkstaGetInfo
        pipe_rpc(smb, "srvsvc", fid(9), "4b324fc8-1670-01d3-1278-5a47bf6ee188", 3, 0,
                 [(15, ndr_str("\\\\10.0.0.20") + b"\x01\x00\x00\x00" + b"\x00" * 16, b"\x00" * 40)])
        pipe_rpc(smb, "wkssvc", fid(10), "6bffd098-a112-3610-9833-46c3f87e345a", 1, 0,
                 [(0, ndr_str("\\\\10.0.0.20") + b"\x64\x00\x00\x00", b"\x00" * 40)])
    smb.tree_disconnect()
    smb.logoff()
    s.close()


def t_psexec(tr, benign=False):
    s, smb = smb2_session(tr, CLIENT, SRV, 50130)
    if not benign:
        smb.tree("\\\\10.0.0.20\\ADMIN$", 1)
        smb.create("PSEXESVC.exe", fid(1), disposition=5)
        smb.write(fid(1), b"MZ" + b"\x00" * 510)   # inert stand-in for the service binary (not a program)
        smb.close(fid(1))
        smb.tree_disconnect()
        smb.tree("\\\\10.0.0.20\\IPC$", 2, pipe=True)
        pipe_rpc(smb, "svcctl", fid(2), "367abb81-9844-35f1-ad32-98f038001003", 2, 0, [
            (15, ndr_str("10.0.0.20") + b"\x00" * 4 + struct.pack("<I", 0xF003F), HANDLE + b"\x00" * 4),   # ROpenSCManagerW
            (12, HANDLE + ndr_str_noptr("PSEXESVC") + ndr_str("PSEXESVC") + struct.pack("<IIII", 0xF01FF, 0x10, 3, 1)
             + ndr_str_noptr("%SystemRoot%\\PSEXESVC.exe") + b"\x00" * 20, b"\x00" * 4 + HANDLE + b"\x00" * 4),  # RCreateServiceW
            (19, HANDLE + b"\x00" * 8, b"\x00" * 4),                                                           # RStartServiceW
            (0, HANDLE, HANDLE + b"\x00" * 4)])                                                                 # RCloseServiceHandle
        for i, p in enumerate(["PSEXESVC", "PSEXESVC-WS01-4242-stdin", "PSEXESVC-WS01-4242-stdout", "PSEXESVC-WS01-4242-stderr"]):
            smb.create(p, fid(20 + i))
            smb.write(fid(20 + i), b"\x00" * 64)
    else:
        smb.tree("\\\\10.0.0.20\\docs", 1)
        smb.create("reports\\q3.docx", fid(3))
        smb.read(fid(3), b"PK\x03\x04" + b"\x00" * 300)
        smb.close(fid(3))
        smb.tree_disconnect()
        smb.tree("\\\\10.0.0.20\\IPC$", 2, pipe=True)
        # "sc \\host query spooler": open the SCM and one service, query its status (no create)
        pipe_rpc(smb, "svcctl", fid(4), "367abb81-9844-35f1-ad32-98f038001003", 2, 0, [
            (15, ndr_str("10.0.0.20") + b"\x00" * 4 + struct.pack("<I", 0x1), HANDLE + b"\x00" * 4),
            (16, HANDLE + ndr_str_noptr("Spooler") + struct.pack("<I", 0x4), HANDLE + b"\x00" * 4),
            (6, HANDLE, b"\x10\x00\x00\x00\x04\x00\x00\x00" + b"\x00" * 24),
            (0, HANDLE, HANDLE + b"\x00" * 4)])
    smb.tree_disconnect()
    smb.logoff()
    s.close()


def t_forced_auth(tr, variant):
    dst = EXT if variant.startswith("attack") else SRV
    if variant.endswith("smb1"):
        s = Sess(tr, CLIENT, dst, 50140, 445).open()
        smb = SMB1(s)
        smb.negotiate()
        smb.session_setup("alice", "LAB", 0)
        smb.tree("\\\\%s\\SHARE" % dst)
        s.close()
    else:
        s, smb = smb2_session(tr, CLIENT, dst, 50141, final_status=0)
        smb.tree("\\\\%s\\share" % dst, 1, status=0 if dst == SRV else 0xC0000022)
        smb.logoff()
        s.close()


def t_eternalblue(tr, variant):
    s = Sess(tr, "10.0.0.66", SRV, 50150, 445).open()
    smb = SMB1(s)
    smb.negotiate()
    smb.session_setup("", "", 0)  # anonymous-style session (filler NTLM)
    smb.tree("\\\\10.0.0.20\\IPC$")
    if variant == "check":
        # MS17-010 check (smb_ms17_010.rb make_smb_trans_ms17_010): TRANSACTION PeekNamedPipe on FID 0, \PIPE\
        words = struct.pack("<HHHHBBHIHHHHHBB", 0, 0, 0xFFFF, 0xFFFF, 0, 0, 0, 0, 0, 0, 74, 0, 74, 2, 0) + struct.pack("<HH", 0x23, 0)
        s.c(smb.req(0x25, words, b"\\PIPE\\\x00", flags2=0x2801))
        s.s(smb.resp(0x25, b"", b"", 0xC0000205))  # STATUS_INSUFF_SERVER_RESOURCES
        smb.mid += 1
        # DoublePulsar knock (make_smb_trans2_doublepulsar): TRANS2 SESSION_SETUP (0x000e), MID 65
        words = struct.pack("<HHHHBBHIHHHHHBB", 12, 0, 1, 0, 0, 0, 0, 0x00A4D9A6, 0, 12, 66, 0, 78, 1, 0) + struct.pack("<H", 0x0E)
        s.c(smb.req(0x32, words, b"\x00" + b"\x00" * 12, flags2=0xC007, mid=65))
        s.s(smb.resp(0x32, b"", b"", 0xC0000002, mid=65))  # STATUS_NOT_IMPLEMENTED (no implant)
    else:
        # exploit stage (ms17_010_eternalblue.rb send_big_trans2): NT_TRANSACT, Function 0, setup 0,
        # TotalDataCount above 0x10000; then TRANS2_SECONDARY fragments. All data bytes are zero filler.
        total = 0x10FE8
        first = total % 4096
        param = b"\x00" * 30
        words = struct.pack("<BHIIIIIIIIBH", 1, 0, len(param), total, len(param), 0, len(param), 76, first, 108, 1, 0) + struct.pack("<H", 0)
        data = b"\x00" * 2 + param + b"\x00" * 2 + b"\x00" * first
        s.c(smb.req(0xA0, words, data, flags2=0xC807))
        s.s(smb.resp(0xA0, b"", b"", 0))
        smb.mid += 1
        for disp in (first, first + 4096):
            w2 = struct.pack("<HHHHHHHHH", 0, 4096, 0, 0, 0, 4096, 56, disp, 0)
            s.c(smb.req(0x33, w2, b"\x00" + b"\x00" * 4096, flags2=0x4801))
    s.close()


def t_smb1_benign(tr):
    # Normal SMB1 use of the same shapes: RAP NetShareEnum over \PIPE\LANMAN (TRANSACTION),
    # TRANS2 FIND_FIRST2 (setup 0x0001), NT_TRANSACT NOTIFY_CHANGE (function 4), small data counts.
    s = Sess(tr, CLIENT, SRV, 50151, 445).open()
    smb = SMB1(s)
    smb.negotiate()
    smb.session_setup("alice", "LAB", 0)
    smb.tree("\\\\10.0.0.20\\IPC$")
    rap = struct.pack("<H", 0) + b"WrLeh\x00B13BWz\x00" + struct.pack("<HH", 1, 4096)
    words = struct.pack("<HHHHBBHIHHHHHBB", len(rap), 0, 1024, 4096, 0, 0, 0, 5000, 0, len(rap), 90, 0, 90 + len(rap), 0, 0)
    s.c(smb.req(0x25, words, b"\\PIPE\\LANMAN\x00" + rap, flags2=0xC807))
    s.s(smb.resp(0x25, b"", b"", 0))
    smb.mid += 1
    params = struct.pack("<HHHHI", 0x16, 1366, 6, 0x0104, 0) + u16("\\docs\\*") + b"\x00\x00"
    words = struct.pack("<HHHHBBHIHHHHHBB", len(params), 0, 10, 4096, 0, 0, 0, 0, 0, len(params), 68, 0, 68 + len(params), 1, 0) + struct.pack("<H", 0x01)
    s.c(smb.req(0x32, words, b"\x00" + params, flags2=0xC807))
    s.s(smb.resp(0x32, b"", b"", 0))
    smb.mid += 1
    words = struct.pack("<BHIIIIIIIIBH", 4, 0, 0, 0, 32, 0, 0, 76, 0, 76, 4, 4) + struct.pack("<IHBB", 0x17, 0x4000, 0, 0)
    s.c(smb.req(0xA0, words, b"", flags2=0xC807))
    s.s(smb.resp(0xA0, b"", b"", 0))
    smb.mid += 1
    s.close()


def t_trustdisc(tr, benign=False):
    s = Sess(tr, CLIENT, DC, 50160, 389).open()
    s.c(ldap_msg(1, ldap_simple_bind("CN=alice,CN=Users,DC=lab,DC=local", "lab-only-placeholder")))
    s.s(ldap_msg(1, ldap_bind_resp()))
    if not benign:
        # dsquery * -filter "(objectClass=trustedDomain)" -attr trustPartner trustDirection trustType
        s.c(ldap_msg(2, ldap_search("DC=lab,DC=local", f_eq("objectClass", "trustedDomain"), ["trustPartner", "trustDirection", "trustType"])))
        s.s(ldap_msg(2, ldap_entry("CN=partner.local,CN=System,DC=lab,DC=local",
                                   [("trustPartner", ["partner.local"]), ("trustDirection", ["3"]), ("trustType", ["2"])])))
        s.s(ldap_msg(2, ldap_done()))
        s.c(ldap_msg(3, ldap_search("CN=System,DC=lab,DC=local", f_eq("objectCategory", "trustedDomain"), ["name", "flatName"])))
        s.s(ldap_msg(3, ldap_done()))
    else:
        s.c(ldap_msg(2, ldap_search("DC=lab,DC=local", f_and(f_eq("objectCategory", "person"), f_eq("sAMAccountName", "alice")), ["cn", "mail", "memberOf"])))
        s.s(ldap_msg(2, ldap_entry("CN=alice,CN=Users,DC=lab,DC=local", [("cn", ["alice"]), ("mail", ["alice@lab.local"])])))
        s.s(ldap_msg(2, ldap_done()))
        s.c(ldap_msg(3, ldap_search("DC=lab,DC=local", f_eq("objectClass", "domain"), ["name", "objectSid"])))
        s.s(ldap_msg(3, ldap_done()))
        s.c(ldap_msg(4, ldap_search("CN=Users,DC=lab,DC=local", f_eq("objectClass", "group"), ["cn", "member"])))
        s.s(ldap_msg(4, ldap_done()))
    s.close()


TRACES = {
    "attack.pcap@t1003": lambda tr: t_dcsync(tr),
    "benign.pcap@t1003": lambda tr: t_dcsync(tr, True),
    "attack-legacy.pcap@t1033": lambda tr: t_qwinsta(tr, "legacy"),
    "attack-lsm.pcap@t1033": lambda tr: t_qwinsta(tr, "lsm"),
    "benign.pcap@t1033": lambda tr: t_qwinsta(tr, "benign"),
    "attack.pcap@t1569": lambda tr: t_psexec(tr),
    "benign.pcap@t1569": lambda tr: t_psexec(tr, True),
    "attack-smb2.pcap@t1187": lambda tr: t_forced_auth(tr, "attack-smb2"),
    "attack-smb1.pcap@t1187": lambda tr: t_forced_auth(tr, "attack-smb1"),
    "benign-smb2.pcap@t1187": lambda tr: t_forced_auth(tr, "benign-smb2"),
    "benign-smb1.pcap@t1187": lambda tr: t_forced_auth(tr, "benign-smb1"),
    "attack-check.pcap@t1210": lambda tr: t_eternalblue(tr, "check"),
    "attack-exploit.pcap@t1210": lambda tr: t_eternalblue(tr, "exploit"),
    "benign.pcap@t1210": lambda tr: t_smb1_benign(tr),
    "attack.pcap@t1482": lambda tr: t_trustdisc(tr),
    "benign.pcap@t1482": lambda tr: t_trustdisc(tr, True),
}


def main():
    key = sys.argv[1]
    out = os.environ.get("OUT") or (len(sys.argv) > 2 and sys.argv[2])
    tr = Trace()
    TRACES[key](tr)
    tr.write(out)
    print(f"{key}: {len(tr.pkts)} frames -> {out}")


if __name__ == "__main__":
    main()
