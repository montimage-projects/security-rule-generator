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
Reads classic pcap (usec or nsec) and pcapng (EPB/SPB/PB, per-interface link type, if_tsresol and
if_tsoffset; sub-microsecond stamps are truncated to the microsecond, as libpcap does); link types
Ethernet, Linux SLL and raw IP. One pcap only: the counter numbers the frames of a single file, so a
multi-file run is rejected (merge with mergecap first, or run each file separately), and so is a pcapng
with more than one section.

Usage: mmt_frames.py [--status FILE] <pcap> <mmt.csv in> <mmt.csv out>     prints a one-line summary
  --status FILE  append one tab-separated key=value line to FILE (run_one.sh's run status): frames_alerts,
                 frames_events_ok, frames_events_ts_mismatch, frames_events_frame_missing,
                 frames_alerts_unresolved (alerts left without a _frame: no event carries a counter, or
                 none matched its frame), frames_read, frames_layers (l4:1013,l3:2) and
                 tuple_source=pcap_frame, or tuple_source=guard_failed when the guard fails.
Exit: 0 every event matched its frame and every alert got a _frame; 1 a timestamp mismatch, a missing
      frame or an unresolved alert (guard failed);
      2 usage or input error (wrong argument count, not a pcap, a multi-section pcapng); no status line.
"""
import json, re, socket, struct, sys

USAGE = "usage: mmt_frames.py [--status FILE] <pcap> <mmt.csv in> <mmt.csv out>"

class InputError(Exception):
    """Input the script refuses (exit 2)."""

def payload(line):
    """-> (offset, dict) of the event JSON at the end of an MMT alert line. The description field before it
    may itself hold '{', so each '{' is tried until one decodes to the rest of the line."""
    dec = json.JSONDecoder(parse_float=str)      # keep the printed digits
    i = line.find("{")
    while i != -1:
        try:
            j, end = dec.raw_decode(line, i)
            if isinstance(j, dict) and not line[end:].strip():
                return i, j
        except ValueError:
            pass
        i = line.find("{", i + 1)
    raise ValueError("no event JSON in MMT line")

def is_event(key, v):
    """An event of an MMT alert JSON: mmt-security prints only event_1, event_2, ... objects, each with
    timestamp, counter and attributes. Other keys (our own _frame, say) are not events."""
    if not isinstance(v, dict) or str(key).startswith("_"):
        return False
    return re.fullmatch(r"event_\d+", str(key)) is not None or "timestamp" in v or "attributes" in v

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
    """Yield (frame_no, sec, usec, link, data) for wanted frames of a pcapng file (f at offset 0).
    Raises InputError on a second section header anywhere in the file (frame counters would restart)."""
    en, ifs, n, sections = "<", [], 0, 0
    while True:
        h = f.read(8)
        if len(h) < 8: return
        bt = struct.unpack(en + "I", h[:4])[0]
        if bt == 0x0A0D0D0A:                        # section header: byte order from the BOM
            sections += 1
            if sections > 1:
                raise InputError("pcapng with more than one section (per-section counter offsets are not "
                                 "supported): split it or rewrite it as one section")
            bom = f.read(4); en = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            bl = struct.unpack(en + "I", h[4:8])[0]; f.seek(bl - 12, 1); ifs = []; continue
        bl = struct.unpack(en + "I", h[4:8])[0]
        if n >= last:                               # past the last wanted frame: only look for sections
            f.seek(bl - 8, 1); continue
        body = f.read(bl - 8)
        if bt == 1:                                 # interface description
            link = struct.unpack(en + "H", body[:2])[0]; res = (10, 6); off = 0; o = 8
            while o + 4 <= len(body) - 4:
                code, ln = struct.unpack(en + "HH", body[o:o + 4])
                if code == 0: break
                if code == 9 and ln >= 1:           # if_tsresol: 10^-v, or 2^-v with the top bit set
                    v = body[o + 4]; res = (2, v & 0x7F) if v & 0x80 else (10, v)
                if code == 14 and ln == 8:          # if_tsoffset: seconds added to every timestamp
                    off = struct.unpack(en + "q", body[o + 4:o + 12])[0]
                o += 4 + ((ln + 3) & ~3)
            ifs.append((link, res, off))
        elif bt in (6, 2):                          # enhanced / obsolete packet block
            n += 1
            if n in want:
                if bt == 6:
                    iid, th, tl, cl = struct.unpack(en + "IIII", body[:16]); data = body[20:20 + cl]
                else:
                    iid, _, th, tl, cl = struct.unpack(en + "HHIII", body[:16]); data = body[20:20 + cl]
                link, (base, exp), off = ifs[iid] if iid < len(ifs) else (1, (10, 6), 0)
                per = base ** exp                   # units per second; integer maths, truncated like libpcap
                s, frac = divmod((th << 32) | tl, per)
                yield n, s + off, frac * 1_000_000 // per, link, data
        elif bt == 3:                               # simple packet block (interface 0, no timestamp)
            n += 1
            if n in want:
                link = ifs[0][0] if ifs else 1
                yield n, None, None, link, body[4:4 + struct.unpack(en + "I", body[:4])[0]]

def args(argv):
    status, pos, i = None, [], 0
    while i < len(argv):
        a = argv[i]
        if a == "--status" and i + 1 < len(argv): status = argv[i + 1]; i += 2; continue
        if a.startswith("--status="): status = a.split("=", 1)[1]; i += 1; continue
        pos.append(a); i += 1
    if len(pos) != 3:
        msg = f"mmt_frames: expected 3 arguments, got {len(pos)}\n{USAGE}"
        if len(pos) > 3:
            msg += ("\nmmt_frames takes exactly one pcap: the event counter numbers the frames of one file, so a "
                    "multi-file run is not supported; merge the files with mergecap or run each file separately")
        raise InputError(msg)
    return status, pos

def main():
    try:
        status, (pcap, inp, outp) = args(sys.argv[1:])
        return run(status, pcap, inp, outp)
    except InputError as e:
        msg = str(e)
        print(msg if msg.startswith("mmt_frames") else f"mmt_frames: {msg}", file=sys.stderr)
        return 2

def run(status, pcap, inp, outp):
    with open(inp, errors="replace") as f:       # line by line, as alerts.py reads it (not str.splitlines)
        lines = list(f)
    want = set()
    for ln in lines:
        if '"detected"' in ln and "{" in ln:
            for k, v in payload(ln)[1].items():
                if is_event(k, v) and "counter" in v: want.add(int(v["counter"]))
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
                raise InputError("neither pcap nor pcapng")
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
    ok = bad = missing = alerts = unresolved = 0; layers = {}
    with open(outp, "w") as w:
        for ln in lines:
            if '"detected"' not in ln or "{" not in ln:
                w.write(ln); continue
            alerts += 1
            i, j = payload(ln); head = ln[:i]      # payload keeps the printed digits
            best = None
            for k, v in j.items():
                if not is_event(k, v) or "counter" not in v: continue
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
            else:                                   # no event with a counter, or none matched its frame
                unresolved += 1
            w.write(head + re.sub(r'"(\d+\.\d+)"', r"\1", json.dumps(j, separators=(",", ":"))) + "\n")
    print(f"mmt_frames: alerts={alerts} events_ok={ok} events_ts_mismatch={bad} events_frame_missing={missing} "
          f"frames_read={n} layers={layers} alerts_unresolved={unresolved}")
    failed = bool(bad or missing or unresolved)
    if status:
        kv = {"frames_alerts": alerts, "frames_events_ok": ok, "frames_events_ts_mismatch": bad,
              "frames_events_frame_missing": missing, "frames_alerts_unresolved": unresolved, "frames_read": n,
              "frames_layers": ",".join(f"{k}:{v}" for k, v in sorted(layers.items())),
              "tuple_source": "guard_failed" if failed else "pcap_frame"}
        with open(status, "a") as s:
            s.write("\t".join(f"{k}={v}" for k, v in kv.items()) + "\n")
    return 1 if failed else 0

sys.exit(main())
