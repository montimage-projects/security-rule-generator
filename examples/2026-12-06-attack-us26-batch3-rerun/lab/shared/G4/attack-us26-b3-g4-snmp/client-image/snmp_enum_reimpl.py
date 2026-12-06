#!/usr/bin/env python3
"""Reimplementation (NOT the real tool) of the SNMP request sequence of Metasploit's
auxiliary/scanner/snmp/snmp_enum against a Linux net-snmp agent, Metasploit Framework tag 6.4.0
(commit b461f08ba3814614508938451552cffc33ac3c68). Sources (URL + sha256 of the file at 6.4.0):
  modules/auxiliary/scanner/snmp/snmp_enum.rb     f1fcbf27abc6de63cdb6b0bfa0bb50f1626857968c431cbd5b2ba9d1ac12a661
  lib/msf/core/exploit/remote/snmp_client.rb      bbf20e81edc34e7979db163f33e2edd69c82f823b164222ab165f7bddc689381
  lib/snmp/manager.rb (vendored ruby-snmp)        2d8e5020bdb3c701ae80d396672017f36b90de71a4f20f5fa9204360883ec035
https://github.com/rapid7/metasploit-framework/blob/6.4.0/modules/auxiliary/scanner/snmp/snmp_enum.rb
Reproduced: SNMPClient defaults COMMUNITY=public, VERSION=1 (SNMPv1), TIMEOUT=1, RETRIES=1;
get_value = one GetRequest per OID with a NULL value, in snmp_enum.rb order; walk([cols]) =
GetNextRequest carrying every column as a varbind, re-sent with the returned names until the
index column leaves its subtree (manager.rb#walk). The Windows-only branches (sysDescr =~ /Windows/:
LanMgr users/shares, IIS counters) are skipped because the agent is Linux, as in the module.
Departure: each walk is capped at MAXROWS rows to keep the trace under 1 MB (the module walks to the end).
Request ids: manager.rb starts at rand(2**31); here a fixed seed keeps the trace reproducible."""
import random, socket, sys
HOST, COMM, MAXROWS = sys.argv[1], b"public", int(sys.argv[2]) if len(sys.argv) > 2 else 40
rid = random.Random(91).randrange(2**31)

def ln(n):
    if n < 128: return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big"); return bytes([0x80 | len(b)]) + b
def tlv(t, v): return bytes([t]) + ln(len(v)) + v
def eint(i):
    b = i.to_bytes(max(1, (i.bit_length() + 8) // 8), "big", signed=True); return tlv(2, b)
def eoid(s):
    p = [int(x) for x in s.split(".")]; out = bytes([40 * p[0] + p[1]])
    for n in p[2:]:
        enc = [n & 0x7f]; n >>= 7
        while n: enc.insert(0, 0x80 | (n & 0x7f)); n >>= 7
        out += bytes(enc)
    return tlv(6, out)
def dec(b, i):
    t = b[i]; l = b[i + 1]; i += 2
    if l & 0x80:
        k = l & 0x7f; l = int.from_bytes(b[i:i + k], "big"); i += k
    return t, b[i:i + l], i + l
def doid(v):
    p = [v[0] // 40, v[0] % 40]; n = 0
    for x in v[1:]:
        n = (n << 7) | (x & 0x7f)
        if not x & 0x80: p.append(n); n = 0
    return ".".join(map(str, p))

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sock.settimeout(1)
def request(pdu_tag, oids):
    global rid
    rid += 1
    vbl = b"".join(tlv(0x30, eoid(o) + b"\x05\x00") for o in oids)
    pdu = tlv(pdu_tag, eint(rid) + eint(0) + eint(0) + tlv(0x30, vbl))
    msg = tlv(0x30, eint(0) + tlv(4, COMM) + pdu)          # version 0 = SNMPv1
    for _ in range(2):                                      # RETRIES=1 -> 2 tries
        sock.sendto(msg, (HOST, 161))
        try:
            data, _ = sock.recvfrom(8000)
        except socket.timeout:
            continue
        _, body, _ = dec(data, 0)
        _, _, i = dec(body, 0); _, _, i = dec(body, i)         # version, community
        _, pdu_b, _ = dec(body, i)
        _, _, j = dec(pdu_b, 0); _, es, j = dec(pdu_b, j); _, _, j = dec(pdu_b, j)
        _, vbs, _ = dec(pdu_b, j)
        out, k = [], 0
        while k < len(vbs):
            _, vb, k = dec(vbs, k); _, o, m = dec(vb, 0); t, val, _ = dec(vb, m)
            out.append((doid(o), t, val))
        return int.from_bytes(es, "big"), out
    return None, []

def get_value(oid):
    request(0xA0, [oid])

def walk(cols):
    start = list(cols); cur = list(cols); last = cols[0]
    for _ in range(MAXROWS):
        es, vbl = request(0xA1, cur)
        if es is None or es != 0 or not vbl:            # SNMPv1 end of MIB = noSuchName error
            return
        name = vbl[0][0]
        if [int(x) for x in name.split(".")] <= [int(x) for x in last.split(".")]: return
        if not (name + ".").startswith(start[0] + "."): return
        last = name; idx = name[len(start[0]):]
        cur = [v[0] if v[0] == start[n] + idx else start[n] + idx for n, v in enumerate(vbl)]  # validate_row

for o in ["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.4.0", "1.3.6.1.2.1.1.6.0",
          "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.25.1.1.0", "1.3.6.1.2.1.25.1.2.0",
          "1.3.6.1.2.1.4.1.0", "1.3.6.1.2.1.4.2.0", "1.3.6.1.2.1.6.10.0", "1.3.6.1.2.1.6.11.0",
          "1.3.6.1.2.1.6.12.0", "1.3.6.1.2.1.4.3.0", "1.3.6.1.2.1.4.9.0", "1.3.6.1.2.1.4.10.0"]:
    get_value(o)
p = "1.3.6.1.2.1."
walk([p + "2.2.1." + c for c in ("1", "2", "6", "3", "4", "5", "10", "16", "7")])      # interfaces
walk([p + "4.20.1." + c for c in ("2", "1", "3", "4")])                               # IP addresses
walk([p + "4.21.1." + c for c in ("1", "7", "11", "3")])                              # routing
walk([p + "6.13.1." + c for c in ("2", "3", "4", "5", "1")])                          # TCP connections
walk([p + "7.5.1.1", p + "7.5.1.2"])                                                   # UDP listeners
walk([p + "25.2.3.1." + c for c in ("1", "2", "3", "4", "5", "6")])                   # storage
for c in ("1", "2", "3", "4", "5", "6"):
    get_value(p + "25.3.8.1." + c + ".1")                                              # file system
walk([p + "25.3.2.1." + c for c in ("1", "2", "5", "3")])                             # devices
walk([p + "25.6.3.1.1", p + "25.6.3.1.2"])                                             # software
walk([p + "25.4.2.1." + c for c in ("1", "2", "4", "5", "7")])                        # processes
print("snmp_enum reimplementation done")
