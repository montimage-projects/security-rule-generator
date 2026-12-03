#!/usr/bin/env python3
"""Compromised-host side (the lab's generator) of mission 288.meterpreter_session.

It behaves on the wire like the documented stagers but never executes anything it receives:
  windows stager (block_recv): connect, read a 4-byte little-endian length, read that many bytes
  python stager (Payload::Python::ReverseTcp): connect, l=struct.unpack('>I', s.recv(4)), read l bytes
Then it keeps the connection open and reads the session requests; in attack-msf4 it answers each request with a
Metasploit 4.15-format response packet (XOR key + TLV, packet type 1), as the 2017 meterpreter would.
  attack       real msfconsole 6.5.13 handlers: windows x86 on 443, windows x64 on 4444, python on 8001
  attack-msf4  the Metasploit 4.15 emulator: windows x86 on 443, python on 8001
  attack-shell windows/shell_reverse_tcp on 4445: the victim's cmd.exe banner and prompt, then two command outputs
  benign       real executables (pip's distlib launchers t32.exe/t64.exe), an ELF and Python source sent through a
               length-prefixed echo service (4444) and fetched over HTTP (8080); a Windows telnet session on 23
"""
import random, socket, struct, sys, time

MODE = sys.argv[1] if len(sys.argv) > 1 else "attack"
H = "victim"
rnd = random.Random(7)
STR, UINT = 1 << 16, 1 << 17


def recvn(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(min(65536, n - len(b)))
        if not d:
            break
        b += d
    return b


def tlv(t, v):
    if t & STR == STR:
        v = v.encode() + b"\0"
    elif t & UINT == UINT:
        v = struct.pack(">I", v)
    return struct.pack(">II", len(v) + 8, t) + v


def msf4_response(req_plain_tlvs):
    raw = b"".join(req_plain_tlvs) + tlv(UINT | 4, 0)
    raw = struct.pack(">II", len(raw) + 8, 1) + raw
    key = 0
    for i in range(4):
        key |= (rnd.randrange(254) + 1) << (8 * i)
    kv = struct.pack("<I", key)
    return struct.pack(">I", key) + bytes(b ^ kv[i % 4] for i, b in enumerate(raw))


def read_msf4_packet(s):
    hdr = recvn(s, 12)
    if len(hdr) < 12:
        return None
    kv = hdr[3::-1]
    plain = bytes(hdr[4 + i] ^ kv[i % 4] for i in range(8))
    ln = struct.unpack(">I", plain[:4])[0]
    body = recvn(s, ln - 8)
    dec = bytes(b ^ kv[(i + 8) % 4] for i, b in enumerate(body))
    out, i = [], 0
    while i + 8 <= len(dec):          # keep method and request id
        tl, tt = struct.unpack(">II", dec[i:i + 8])
        if tt in (STR | 1, STR | 2):
            out.append(dec[i:i + tl])
        i += max(tl, 8)
    return out


def stager(port, endian, msf4=False, idle=10):
    s = socket.create_connection((H, port), 10)
    n = struct.unpack(endian + "I", recvn(s, 4))[0]
    stage = recvn(s, n)
    print("port", port, "stage", n, "bytes, got", len(stage), "head", stage[:16].hex(), flush=True)
    s.settimeout(idle)
    t0 = time.time()
    try:
        while time.time() - t0 < idle:
            if msf4:
                tl = read_msf4_packet(s)
                if tl is None:
                    break
                s.sendall(msf4_response(tl))
            else:
                d = s.recv(65536)
                if not d:
                    break
                print("port", port, "session bytes", len(d), d[:32].hex(), flush=True)
    except OSError:
        pass
    s.close()


def shell(port):
    s = socket.create_connection((H, port), 10)
    s.sendall(b"Microsoft Windows [Version 6.0.6002]\r\nCopyright (c) 2006 Microsoft Corporation.  All rights reserved.\r\n\r\nC:\\Users\\victim\\Downloads>")
    time.sleep(3)
    s.sendall(b"\r\nC:\\Users\\victim\\Downloads>")
    time.sleep(2)
    s.close()


def benign():
    files = ["/usr/local/lib/python3.12/site-packages/pip/_vendor/distlib/t32.exe",
             "/usr/local/lib/python3.12/site-packages/pip/_vendor/distlib/t64.exe",
             "/usr/local/bin/python3.12", "/usr/local/lib/python3.12/json/decoder.py"]
    for f in files:   # length-prefixed upload + echo: little-endian for binaries, big-endian for the .py
        data = open(f, "rb").read()
        e = ">" if f.endswith(".py") else "<"
        s = socket.create_connection((H, 4444), 10)
        s.sendall(e.encode() + struct.pack(e + "I", len(data)) + data)
        n = struct.unpack(e + "I", recvn(s, 4))[0]
        back = recvn(s, n)
        print("echo", f, len(data), len(back), flush=True)
        s.close()
        time.sleep(0.5)
    for name in ("t32.exe", "t64.exe", "python3.12", "decoder.py"):
        s = socket.create_connection((H, 8080), 10)
        s.sendall(("GET /" + name + " HTTP/1.1\r\nHost: victim\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.0)\r\nConnection: close\r\n\r\n").encode())
        got = b""
        while True:
            d = s.recv(65536)
            if not d:
                break
            got += d
        print("http", name, len(got), flush=True)
        s.close()
        time.sleep(0.5)
    s = socket.create_connection((H, 23), 10)   # Windows telnet server: banner from the server side (port 23)
    print("telnet", recvn(s, 40)[:40], flush=True)
    s.sendall(b"dir\r\n")
    time.sleep(2)
    s.close()


def main():
    time.sleep(2)
    if MODE == "attack":
        stager(443, "<")
        stager(4444, "<")
        stager(8001, ">")
    elif MODE == "attack-msf4":
        stager(443, "<", msf4=True)
        stager(8001, ">", msf4=True)
    elif MODE == "attack-shell":
        shell(4445)
    elif MODE == "benign":
        benign()
    else:
        sys.exit("Error: unknown mode " + MODE)
    print("done", MODE, flush=True)


main()
