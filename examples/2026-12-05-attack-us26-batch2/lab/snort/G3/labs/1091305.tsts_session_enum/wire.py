"""wire.py - stdlib-only frame builders for crafted cyberlab traces (snort-G3, issue #91 batch 2).

Writes classic pcap (Ethernet/IPv4/TCP) with real three-way handshakes, MSS segmentation,
ACKs and FIN exchange, plus SMB1, SMB2, NetBIOS session service and DCE/RPC (connection-
oriented, MS-RPCE / C706) message builders. Every message carries only protocol headers
and inert placeholder bodies: no exploit payload, shellcode or credential material.
Deterministic: fixed timestamps, no randomness.
"""
import struct

def _csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def ip4(s):
    return bytes(int(x) for x in s.split("."))

class Pcap:
    def __init__(self, t0=1764950400.0):
        self.t = t0
        self.pk = []
        self.ident = 100
    def add(self, frame, dt=0.0005):
        self.t += dt
        self.pk.append((self.t, frame))
    def gap(self, seconds):
        self.t += seconds
    def write(self, path):
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, p in self.pk:
                sec = int(ts); usec = int(round((ts - sec) * 1e6))
                if usec >= 1000000:
                    sec += 1; usec -= 1000000
                f.write(struct.pack("<IIII", sec, usec, len(p), len(p)) + p)

class TCP:
    """One TCP connection between client c and server s."""
    def __init__(self, pc, cip, sip, cport, sport, cmac=1, smac=2, mss=1448, isn=(1000, 5000)):
        self.pc = pc
        self.ip = {"c": ip4(cip), "s": ip4(sip)}
        self.port = {"c": cport, "s": sport}
        self.mac = {"c": bytes([2, 0, 0, 0, 0, cmac]), "s": bytes([2, 0, 0, 0, 0, smac])}
        self.seq = {"c": isn[0], "s": isn[1]}
        self.mss = mss
    def _frame(self, side, flags, payload=b"", dt=0.0005):
        o = "s" if side == "c" else "c"
        src, dst = self.ip[side], self.ip[o]
        ack = self.seq[o] if flags & 0x10 else 0
        hdr = struct.pack("!HHIIBBHHH", self.port[side], self.port[o], self.seq[side], ack,
                          5 << 4, flags, 64240, 0, 0)
        ph = src + dst + struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
        c = _csum(ph + hdr + payload)
        hdr = hdr[:16] + struct.pack("!H", c) + hdr[18:]
        self.pc.ident += 1
        iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(hdr) + len(payload), self.pc.ident & 0xFFFF,
                          0x4000, 64 if side == "c" else 128, 6, 0, src, dst)
        iph = iph[:10] + struct.pack("!H", _csum(iph)) + iph[12:]
        eth = self.mac[o] + self.mac[side] + b"\x08\x00"
        self.pc.add(eth + iph + hdr + payload, dt)
        self.seq[side] = (self.seq[side] + len(payload) + (1 if flags & 0x03 else 0)) & 0xFFFFFFFF
    def open(self):
        self._frame("c", 0x02)
        self._frame("s", 0x12)
        self._frame("c", 0x10)
        return self
    def send(self, side, data, dt=0.001):
        o = "s" if side == "c" else "c"
        for i in range(0, len(data), self.mss):
            chunk = data[i:i + self.mss]
            last = i + self.mss >= len(data)
            self._frame(side, 0x18 if last else 0x10, chunk, dt)
        self._frame(o, 0x10)
    def c(self, data, dt=0.001):
        self.send("c", data, dt)
    def s(self, data, dt=0.001):
        self.send("s", data, dt)
    def close(self):
        self._frame("c", 0x11)
        self._frame("s", 0x11)
        self._frame("c", 0x10)

def nbss(msg):
    return b"\x00" + struct.pack("!I", len(msg))[1:]+ msg

def u16(s):
    return s.encode("utf-16-le")

# ---------------------------------------------------------------- DCE/RPC (C706, MS-RPCE)
NDR = ("8a885d04-1ceb-11c9-9fe8-08002b104860", 2)

def uuid_le(u):
    h = u.replace("-", "")
    b = bytes.fromhex(h)
    return b[0:4][::-1] + b[4:6][::-1] + b[6:8][::-1] + b[8:]

def _rpc_hdr(ptype, flags, body_len, call_id, auth_len=0):
    return struct.pack("<BBBB4sHHI", 5, 0, ptype, flags, b"\x10\x00\x00\x00", 16 + body_len, auth_len, call_id)

def rpc_bind(call_id, iface, ver, ctx=0, auth=b""):
    body = struct.pack("<HHI", 4280, 4280, 0) + struct.pack("<B3x", 1)
    body += struct.pack("<HBx", ctx, 1) + uuid_le(iface) + struct.pack("<HH", ver[0], ver[1])
    body += uuid_le(NDR[0]) + struct.pack("<I", NDR[1])
    return _rpc_hdr(11, 3, len(body) + len(auth), call_id, max(0, len(auth) - 8)) + body + auth

def rpc_bind_ack(call_id, secaddr=b"", auth=b""):
    sa = struct.pack("<H", len(secaddr)) + secaddr
    pad = (4 - (8 + len(sa)) % 4) % 4
    body = struct.pack("<HHI", 4280, 4280, 0x1234) + sa + b"\x00" * pad
    body += struct.pack("<B3x", 1) + struct.pack("<HH", 0, 0) + uuid_le(NDR[0]) + struct.pack("<I", NDR[1])
    return _rpc_hdr(12, 3, len(body) + len(auth), call_id, max(0, len(auth) - 8)) + body + auth

def sec_trailer(level, ctx_id=0, auth_type=9, token_len=16):
    """auth_verifier: sec_trailer (8 bytes) + opaque token placeholder (zeros, no key material)."""
    return struct.pack("<BBBBI", auth_type, level, 0, 0, ctx_id) + b"\x00" * token_len

def rpc_request(call_id, opnum, stub, ctx=0, auth=b""):
    body = struct.pack("<IHH", len(stub), ctx, opnum) + stub
    if auth:
        pad = (16 - len(stub) % 16) % 16
        body += b"\x00" * pad
        auth = auth[:2] + bytes([pad]) + auth[3:]
    return _rpc_hdr(0, 3, len(body) + len(auth), call_id, max(0, len(auth) - 8)) + body + auth

def rpc_response(call_id, stub, ctx=0, auth=b""):
    body = struct.pack("<IHBB", len(stub), ctx, 0, 0) + stub
    if auth:
        pad = (16 - len(stub) % 16) % 16
        body += b"\x00" * pad
        auth = auth[:2] + bytes([pad]) + auth[3:]
    return _rpc_hdr(2, 3, len(body) + len(auth), call_id, max(0, len(auth) - 8)) + body + auth

# ---------------------------------------------------------------- SMB2 (MS-SMB2)
class SMB2:
    def __init__(self, tcp, session=0x0000400000000011):
        self.t = tcp; self.mid = 0; self.sid = 0; self.tid = 0; self.session = session
        self.fid_n = 0
    def _hdr(self, cmd, resp=False, status=0, tid=None, sid=None, mid=None):
        flags = 1 if resp else 0
        return struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 1, status, cmd, 1 if not resp else 32, flags, 0,
                           self.mid if mid is None else mid, 0xFEFF, self.tid if tid is None else tid,
                           self.sid if sid is None else sid, b"\x00" * 16)
    def req(self, cmd, body):
        self.t.c(nbss(self._hdr(cmd) + body))
    def resp(self, cmd, body, status=0):
        self.t.s(nbss(self._hdr(cmd, True, status) + body))
        self.mid += 1
    def negotiate(self):
        d = [0x0202, 0x0210, 0x0300, 0x0302]
        body = struct.pack("<HHHHI16sQ", 36, len(d), 1, 0, 0x7f, b"G3CLIENTGUID0000", 0) + b"".join(struct.pack("<H", x) for x in d)
        self.req(0, body)
        blob = b"\x60\x28\x06\x06\x2b\x06\x01\x05\x05\x02\xa0\x1e\x30\x1c\xa0\x1a\x30\x18\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x1e"[:42]
        body = struct.pack("<HHHH16sIIIIQQHHI", 65, 1, 0x0302, 0, b"G3SERVERGUID0000", 0x2f, 8388608, 8388608, 8388608,
                           0x01DC660000000000, 0, 128, len(blob), 0) + blob
        self.resp(0, body)
    def _ntlmssp(self, mtype, extra=b""):
        return b"NTLMSSP\x00" + struct.pack("<I", mtype) + extra
    def session_setup(self, challenge=b"\x5a\x3c\x91\x07\xe4\x18\x6b\xd2"):
        """NTLMSSP NEGOTIATE / CHALLENGE / AUTHENTICATE carried raw (no SPNEGO), with an all-zero
        AUTHENTICATE (placeholder: no LM/NT response, no user or key material)."""
        neg = self._ntlmssp(1, struct.pack("<I", 0xe2088297) + b"\x00" * 16)
        self.req(1, struct.pack("<HBBIIHHQ", 25, 0, 1, 1, 0, 88, len(neg), 0) + neg)
        self.sid = self.session
        chal = self._ntlmssp(2, struct.pack("<HHI", 0, 0, 56) + struct.pack("<I", 0xe2898215) + challenge + b"\x00" * 8 + struct.pack("<HHI", 0, 0, 56))
        self.resp(1, struct.pack("<HHHH", 9, 0, 72, len(chal)) + chal, status=0xC0000016)
        auth = self._ntlmssp(3, b"\x00" * 52)
        self.req(1, struct.pack("<HBBIIHHQ", 25, 0, 1, 1, 0, 88, len(auth), 0) + auth)
        self.resp(1, struct.pack("<HHHH", 9, 0, 0, 0))
    def tree_connect(self, path, pipe=True, tid=1):
        p = u16(path)
        self.req(3, struct.pack("<HHHH", 9, 0, 72, len(p)) + p)
        self.tid = tid
        self.resp(3, struct.pack("<HBBIII", 16, 2 if pipe else 1, 0, 0x30 if pipe else 0x800, 0, 0x1f01ff))
    def create(self, name, disp=1, opts=0x40):
        n = u16(name)
        body = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x0012019f, 0x80, 7, disp, opts, 120, len(n), 0, 0) + n
        self.req(5, body)
        self.fid_n += 1
        fid = struct.pack("<QQ", 0x100 + self.fid_n, 0xffffffff00000000 + self.fid_n)
        body = struct.pack("<HBBIQQQQQQII", 89, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x80, 0) + fid + struct.pack("<II", 0, 0)
        self.resp(5, body)
        return fid
    def write(self, fid, data):
        self.req(9, struct.pack("<HHIQ", 49, 112, len(data), 0) + fid + struct.pack("<IIHHI", 0, 0, 0, 0, 0) + data)
        self.resp(9, struct.pack("<HHIIHH", 17, 0, len(data), 0, 0, 0))
    def read(self, fid, data):
        self.req(8, struct.pack("<HBBIQ", 49, 0x50, 0, 4280, 0) + fid + struct.pack("<IIIHH", 0, 0, 0, 0, 0) + b"\x00")
        self.resp(8, struct.pack("<HBBIII", 17, 80, 0, len(data), 0, 0) + data)
    def transceive(self, fid, data, out):
        self.req(11, struct.pack("<HHI", 57, 0, 0x0011C017) + fid + struct.pack("<IIIIIIII", 120, len(data), 0, 120, 0, 4280, 1, 0) + data)
        self.resp(11, struct.pack("<HHI", 49, 0, 0x0011C017) + fid + struct.pack("<IIIIII", 112, 0, 112, len(out), 0, 0) + out)
    def close(self, fid):
        self.req(6, struct.pack("<HHI", 24, 0, 0) + fid)
        self.resp(6, struct.pack("<HHIQQQQQQI", 60, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    def tree_disconnect(self):
        self.req(4, struct.pack("<HH", 4, 0))
        self.resp(4, struct.pack("<HH", 4, 0))
    def logoff(self):
        self.req(2, struct.pack("<HH", 4, 0))
        self.resp(2, struct.pack("<HH", 4, 0))

def smb2_rpc_call(smb, pipe, iface, ver, calls, transceive=True, level=0):
    """Open \\pipe, bind iface, issue calls [(opnum, stub, response_stub)] and close.
    level > 0 adds an auth verifier placeholder (sec_trailer + zero token) at that auth level."""
    a = (lambda: sec_trailer(level, auth_type=10)) if level else (lambda: b"")
    fid = smb.create(pipe)
    smb.write(fid, rpc_bind(1, iface, ver, auth=a()))
    smb.read(fid, rpc_bind_ack(1, b"\\PIPE\\" + pipe.encode() + b"\x00", auth=a()))
    cid = 2
    for opnum, stub, rstub in calls:
        if transceive:
            smb.transceive(fid, rpc_request(cid, opnum, stub, auth=a()), rpc_response(cid, rstub, auth=a()))
        else:
            smb.write(fid, rpc_request(cid, opnum, stub, auth=a()))
            smb.read(fid, rpc_response(cid, rstub, auth=a()))
        cid += 1
    smb.close(fid)

# ---------------------------------------------------------------- SMB1 (MS-CIFS / MS-SMB)
class SMB1:
    def __init__(self, tcp, flags2=0xc807, pid=0xfeff):
        self.t = tcp; self.uid = 0; self.tid = 0; self.mid = 1; self.flags2 = flags2; self.pid = pid
    def hdr(self, cmd, resp=False, status=0, flags2=None, mid=None, tid=None, uid=None):
        return struct.pack("<4sBIBH12sHHHH", b"\xffSMB", cmd, status, 0x98 if resp else 0x18,
                           self.flags2 if flags2 is None else flags2, b"\x00" * 12,
                           self.tid if tid is None else tid, self.pid, self.uid if uid is None else uid,
                           self.mid if mid is None else mid)
    def req(self, cmd, words, data, **kw):
        self.t.c(nbss(self.hdr(cmd, **kw) + bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data))
    def resp(self, cmd, words, data, status=0, **kw):
        self.t.s(nbss(self.hdr(cmd, True, status, **kw) + bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data))
        self.mid += 1
    def negotiate(self, ext=True, challenge=None):
        self.req(0x72, b"", b"\x02NT LM 0.12\x00")
        if ext:
            words = struct.pack("<HBHHIIIIQhB", 0, 3, 50, 1, 16644, 65536, 0, 0x8000f3fd, 0x01DC660000000000, 0, 0)
            self.resp(0x72, words, b"G3SERVERGUID0000")
        else:
            ch = challenge or b"\x5a\x3c\x91\x07\xe4\x18\x6b\xd2"
            words = struct.pack("<HBHHIIIIQhB", 0, 3, 50, 1, 16644, 65536, 0, 0x0000f3fd, 0x01DC660000000000, 0, 8)
            self.resp(0x72, words, ch + u16("LAB\x00"))
    def session_setup_anon(self):
        words = struct.pack("<BBHHHHIHHII", 0xff, 0, 0, 61440, 2, 1, 0, 0, 0, 0, 0x000000d4)
        self.req(0x73, words, b"\x00\x00" + b"Windows 2000 2195\x00Windows 2000 5.0\x00")
        self.uid = 0x0800
        self.resp(0x73, struct.pack("<BBHH", 0xff, 0, 0, 0), b"Windows 5.1\x00Windows 2000 LAN Manager\x00")
    def session_setup_ntlmssp(self, challenge):
        neg = b"NTLMSSP\x00" + struct.pack("<I", 1) + struct.pack("<I", 0xe2088297) + b"\x00" * 16
        words = struct.pack("<BBHHHHIHII", 0xff, 0, 0, 61440, 2, 1, 0, len(neg), 0, 0x8000e05c)
        self.req(0x73, words, neg + b"Unix\x00Samba\x00")
        self.uid = 0x0801
        chal = b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", 0, 0, 56) + struct.pack("<I", 0xe2898215) + challenge + b"\x00" * 8 + struct.pack("<HHI", 0, 0, 56)
        self.resp(0x73, struct.pack("<BBHHH", 0xff, 0, 0, 0, len(chal)), chal + b"Windows\x00Windows\x00", status=0xC0000016)
        auth = b"NTLMSSP\x00" + struct.pack("<I", 3) + b"\x00" * 52
        self.req(0x73, struct.pack("<BBHHHHIHII", 0xff, 0, 0, 61440, 2, 1, 0, len(auth), 0, 0x8000e05c), auth + b"Unix\x00Samba\x00")
        self.resp(0x73, struct.pack("<BBHHH", 0xff, 0, 0, 0, 0), b"Windows\x00Windows\x00")
    def tree_connect(self, path, service=b"?????\x00", tid=0x0800):
        self.req(0x75, struct.pack("<BBHHH", 0xff, 0, 0, 0x0008, 1), b"\x00" + u16(path + "\x00") + service)
        self.tid = tid
        self.resp(0x75, struct.pack("<BBHH", 0xff, 0, 0, 1), b"IPC\x00")
    def trans2(self, sub, params, data, total_data=None, resp_status=0, resp=True):
        setup = struct.pack("<H", sub)
        off = 32 + 1 + 30 + 2 + 2
        pad1 = b"\x00" * ((4 - off % 4) % 4)
        poff = off + len(pad1)
        pad2 = b"\x00" * ((4 - (poff + len(params)) % 4) % 4)
        doff = poff + len(params) + len(pad2)
        words = struct.pack("<HHHHBBHIHHHHHBB", len(params), len(data) if total_data is None else total_data,
                            len(params), 4096, 0, 0, 0, 0, 0, len(params), poff, len(data), doff, 1, 0) + setup
        self.req(0x32, words, pad1 + params + pad2 + data)
        if resp:
            self.resp(0x32, b"", b"", status=resp_status)
    def nt_trans(self, function, params, data, total_data):
        off = 32 + 3 + 38 + 2
        pad1 = b"\x00" * ((4 - off % 4) % 4)
        poff = off + len(pad1)
        pad2 = b"\x00" * ((4 - (poff + len(params)) % 4) % 4)
        doff = poff + len(params) + len(pad2)
        words = struct.pack("<BHIIIIIIIIBH", 1, 0, len(params), total_data, len(params), 0, len(params), poff,
                            len(data), doff, 1, function) + struct.pack("<H", 0)
        self.req(0xa0, words, pad1 + params + pad2 + data)
        self.resp(0xa0, b"", b"")
    def trans2_secondary(self, data, displacement, total):
        fixed = 32 + 3 + 18
        pad = b"\x00" * ((4 - fixed % 4) % 4)
        words = struct.pack("<HHHHHHHHH", 0, total & 0xffff, 0, 0, 0, len(data), fixed + len(pad), displacement & 0xffff, 0xffff)
        self.req(0x33, words, pad + data)
    def nt_create(self, name):
        n = u16(name + "\x00")
        words = struct.pack("<BBHBHIIIQIIIIIB", 0xff, 0, 0, 0, len(n) - 2, 0x16, 0, 0x0002019f, 0, 0x80, 3, 1, 0x40, 2, 0)
        self.req(0xa2, words, b"\x00" + n)
        self.resp(0xa2, struct.pack("<BBHBHI", 0xff, 0, 0, 0, 0x4000, 1) + b"\x00" * 56, b"")
    def close(self):
        self.req(0x04, struct.pack("<HI", 0x4000, 0xffffffff), b"")
        self.resp(0x04, b"", b"")
