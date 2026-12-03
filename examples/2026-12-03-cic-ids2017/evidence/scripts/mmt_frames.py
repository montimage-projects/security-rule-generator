#!/usr/bin/env python3
"""Rebuild the flow tuple of each MMT alert from the pcap frame it fired on (issue #120, part of #98).

mmt-security prints only the attributes a rule reads, so an alert can lack ports or addresses. Every
event of an alert also carries "counter" (pkt->packet_id, mmt-security src/main_sec_standalone.c) and
"timestamp"; counter is the 1-based frame number of the replayed pcap. This script makes one
streaming pass over the pcap, reads only the frames the alerts name, and adds to each alert's JSON a
"_frame" object (timestamp, proto, src, sport, dst, dport, layer) taken from the frame of the event
that set the alert time (the latest event). alerts.py prefers "_frame" over the printed attributes.

Guard: every event of every alert is checked, frame[counter].ts must equal event.timestamp to the
microsecond. Any mismatch or unknown frame exits 1, so the lane fails instead of mis-attributing.
Reads classic pcap (usec or nsec) and pcapng (EPB/SPB/PB, per-interface link type and if_tsresol);
link types Ethernet, Linux SLL and raw IP.

Usage: mmt_frames.py <pcap> <mmt.csv in> <mmt.csv out>     prints a one-line summary
"""
import json, re, socket, struct, sys

def frame_tuple(link, b):
    """-> (layer, proto, src, sport, dst, dport); layer is l4, l3, l2 or ''."""
    if link == 1:                                   # Ethernet (+ 802.1Q / QinQ)
        if len(b) < 14: return ("", 0, "", "", "", "")
        et, off = struct.unpack(">H", b[12:14])[0], 14
        while et in (0x8100, 0x88A8) and len(b) >= off + 4:
            et, off = struct.unpack(">H", b[off + 2:off + 4])[0], off + 4
        mac = lambda x: ":".join(f"{c:02x}" for c in x)
        if et == 0x0806 and len(b) >= off + 28:     # ARP: sender/target IPs, MACs as fallback
            return ("l2", 0, socket.inet_ntoa(b[off + 14:off + 18]), "", socket.inet_ntoa(b[off + 24:off + 28]), "")
        if et not in (0x0800, 0x86DD):
            return ("l2", 0, mac(b[6:12]), "", mac(b[0:6]), "")
    elif link == 113:                               # Linux SLL
        et, off = struct.unpack(">H", b[14:16])[0], 16
    elif link in (101, 12, 228):                    # raw IPv4/IPv6
        off = 0; et = 0x0800 if b and b[0] >> 4 == 4 else 0x86DD
    else:
        return ("", 0, "", "", "", "")
    if et == 0x0800 and len(b) >= off + 20:
        ihl = (b[off] & 15) * 4; pr = b[off + 9]
        src, dst = socket.inet_ntoa(b[off + 12:off + 16]), socket.inet_ntoa(b[off + 16:off + 20])
        frag = struct.unpack(">H", b[off + 6:off + 8])[0] & 0x1FFF
        l4 = off + ihl
    elif et == 0x86DD and len(b) >= off + 40:
        pr = b[off + 6]
        src = socket.inet_ntop(socket.AF_INET6, b[off + 8:off + 24]); dst = socket.inet_ntop(socket.AF_INET6, b[off + 24:off + 40])
        frag, l4 = 0, off + 40
    else:
        return ("", 0, "", "", "", "")
    if pr in (6, 17, 132) and frag == 0 and len(b) >= l4 + 4:
        sp, dp = struct.unpack(">HH", b[l4:l4 + 4])
        return ("l4", pr, src, str(sp), dst, str(dp))
    return ("l3", pr, src, "", dst, "")

def pcapng_frames(f, want, last):
    """Yield (frame_no, sec, usec, link, data) for wanted frames of a pcapng file (f at offset 0)."""
    en, ifs, n = "<", [], 0
    while n < last:
        h = f.read(8)
        if len(h) < 8: return
        bt = struct.unpack(en + "I", h[:4])[0]
        if bt == 0x0A0D0D0A:                        # section header: byte order from the BOM
            bom = f.read(4); en = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            bl = struct.unpack(en + "I", h[4:8])[0]; f.seek(bl - 12, 1); ifs = []; continue
        bl = struct.unpack(en + "I", h[4:8])[0]
        body = f.read(bl - 8)
        if bt == 1:                                 # interface description
            link = struct.unpack(en + "H", body[:2])[0]; res = 1e-6; o = 8
            while o + 4 <= len(body) - 4:
                code, ln = struct.unpack(en + "HH", body[o:o + 4])
                if code == 0: break
                if code == 9 and ln >= 1:
                    v = body[o + 4]; res = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                o += 4 + ((ln + 3) & ~3)
            ifs.append((link, res))
        elif bt in (6, 2):                          # enhanced / obsolete packet block
            n += 1
            if n in want:
                if bt == 6:
                    iid, th, tl, cl = struct.unpack(en + "IIII", body[:16]); data = body[20:20 + cl]
                else:
                    iid, _, th, tl, cl = struct.unpack(en + "HHIII", body[:16]); data = body[20:20 + cl]
                link, res = ifs[iid] if iid < len(ifs) else (1, 1e-6)
                units = (th << 32) | tl
                if res == 1e-6: s, us = divmod(units, 1_000_000)
                else:
                    t = units * res; s = int(t); us = int(round((t - s) * 1e6))
                yield n, s, us, link, data
        elif bt == 3:                               # simple packet block (interface 0, no timestamp)
            n += 1
            if n in want:
                link = ifs[0][0] if ifs else 1
                yield n, None, None, link, body[4:4 + struct.unpack(en + "I", body[:4])[0]]

def main():
    pcap, inp, outp = sys.argv[1:4]
    lines = open(inp, errors="replace").read().splitlines(True)
    want = set()
    for ln in lines:
        if '"detected"' in ln and "{" in ln:
            for k, v in json.loads(ln[ln.find("{"):], parse_float=str).items():
                if isinstance(v, dict) and "counter" in v: want.add(int(v["counter"]))
    frames = {}
    with open(pcap, "rb") as f:
        hdr = f.read(24)
        magic = hdr[:4]
        last = max(want) if want else 0
        if magic == b"\x0a\x0d\x0d\x0a":
            f.seek(0); n = 0
            for no, s, us, link, data in pcapng_frames(f, want, last):
                frames[no] = (s, us, frame_tuple(link, data)); n = no
            en = None
        else:
            en = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">"}.get(magic)
            if en is None:
                print("mmt_frames: neither pcap nor pcapng", file=sys.stderr); sys.exit(2)
            nsec = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
            link = struct.unpack(en + "I", hdr[20:24])[0]
            rec = struct.Struct(en + "IIII"); n = 0
            while n < last:
                h = f.read(16)
                if len(h) < 16: break
                s, frac, cl, _ = rec.unpack(h); n += 1
                if n in want:
                    frames[n] = (s, frac // 1000 if nsec else frac, frame_tuple(link, f.read(cl)))
                else:
                    f.seek(cl, 1)
    ok = bad = missing = alerts = 0; layers = {}
    with open(outp, "w") as w:
        for ln in lines:
            if '"detected"' not in ln or "{" not in ln:
                w.write(ln); continue
            alerts += 1
            head, j = ln[:ln.find("{")], json.loads(ln[ln.find("{"):], parse_float=str)   # keep the printed digits
            best = None
            for k, v in j.items():
                if not (isinstance(v, dict) and "counter" in v): continue
                c = int(v["counter"]); fr = frames.get(c)
                if fr is None: missing += 1; continue
                es, eus = str(v["timestamp"]).split(".") if "." in str(v["timestamp"]) else (str(v["timestamp"]), "0")
                if fr[0] is not None and (fr[0], fr[1]) == (int(es), int(eus.ljust(6, "0")[:6])): ok += 1
                else: bad += 1; continue
                if best is None or (fr[0], fr[1], c) >= best[0]: best = ((fr[0], fr[1], c), fr)
            if best:
                (s, us, _), (_, _, t) = best[0], best[1]
                layer, pr, src, sp, dst, dp = t
                layers[layer or "none"] = layers.get(layer or "none", 0) + 1
                j["_frame"] = {"timestamp": f"{s}.{us:06d}", "counter": best[0][2], "layer": layer, "proto": pr,
                               "src": src, "sport": sp, "dst": dst, "dport": dp}
            w.write(head + re.sub(r'"(\d+\.\d+)"', r"\1", json.dumps(j, separators=(",", ":"))) + "\n")
    print(f"mmt_frames: alerts={alerts} events_ok={ok} events_ts_mismatch={bad} events_frame_missing={missing} "
          f"frames_read={n} layers={layers}")
    sys.exit(1 if (bad or missing) else 0)

main()
