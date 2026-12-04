#!/usr/bin/env python3
"""(Copied from examples/2026-12-02-attack-us26/evidence/scripts/alerts.py; adds msgs.tsv and a 50-line
sample.tsv per run.)
Stream one engine's raw alert log into a compact per-alert table plus per-sid counts,
so the raw log (GBs on the floods) can be deleted.

Usage: alerts.py {snort|snort2|suricata|mmt} <raw alert file> <out dir> [more raw files...]
(Snort 2 alert_csv rotates at 128 MB into alert.csv.<time>: pass every piece.)

Writes (all but sample.tsv stay on the replay host; sample.tsv, 50 rows of public dataset addresses, is committed):
  <out>/alerts.tsv.gz  one row per alert: ts(epoch UTC) sid proto src sport dst dport
                       sid is "gid:sid" when gid != 1 (preprocessor/decoder events)
  <out>/counts_raw.tsv sid, alerts
  <out>/tuples.tsv     sid, src-dst-sport-dport-proto, alerts
  <out>/msgs.tsv       sid, msg (Snort 3 msg / Suricata signature; empty for Snort 2 and MMT)
  <out>/sample.tsv     50 alert rows: the first alert of each sid (most frequent sids first), then
                       further alerts in file order, with the msg appended
  <out>/mmt_events.tsv.gz  mmt only: one row per event of every alert (#120), header
                       alert_row sid event counter timestamp tuple_frame; alert_row is the 1-based row of the
                       alert in alerts.tsv.gz, event the JSON key (event_1, ...), counter the pcap frame number,
                       timestamp as printed, tuple_frame 1 when the event's counter is the one _frame was read
                       from. Like alerts.tsv.gz it stays on the replay host (collect.sh does not copy it).
Input formats:
  snort    Snort 3 alert_json (snort.sh, run with -y -U: "yy/mm/dd-HH:MM:SS.us" UTC)
  snort2   Snort 2.9 alert_csv "timestamp,sig_generator,sig_id,proto,src,srcport,dst,dstport"
           (-y -U: "mm/dd/yy-HH:MM:SS.us" UTC)
  suricata eve.json alert events (ISO-8601 timestamps with offset)
  mmt      mmt_sec_standalone CSV (epoch timestamps in the JSON event payload); when mmt_frames.py has
           added "_frame", the tuple comes from the pcap frame the alert fired on (#120)
"""
import contextlib, gzip, json, os, re, sys
from collections import Counter
from datetime import datetime, timezone

PROTO = {"TCP": 6, "UDP": 17, "ICMP": 1, "ICMPV6": 58, "ICMP6": 58, "IPV6-ICMP": 58, "GRE": 47, "SCTP": 132, "IP": 0}
YEAR = os.environ.get("ALERT_YEAR", "")   # only used if a Snort timestamp has no year

def snort_ts(s, yfirst=False):
    """Snort 2 -y: mm/dd/yy-HH:MM:SS.us ; Snort 3 -y: yy/mm/dd-HH:MM:SS.us ; without -y: mm/dd-..."""
    s = s.strip()
    d, t = s.split("-", 1)
    p = d.split("/")
    if len(p) == 2:
        if not YEAR:
            raise ValueError(f"timestamp without year: {s} (run Snort with -y or set ALERT_YEAR)")
        p.append(YEAR[-2:])
    elif yfirst:
        p = [p[1], p[2], p[0]]
    mo, dd, yy = int(p[0]), int(p[1]), int(p[2])
    hh, mi, ss = t.split(":")
    sec = float(ss)
    dt = datetime(2000 + yy, mo, dd, int(hh), int(mi), int(sec), tzinfo=timezone.utc)
    return f"{dt.timestamp() + (sec - int(sec)):.6f}"

def iso_ts(s):
    s = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", s)
    return f"{datetime.fromisoformat(s).timestamp():.6f}"

def sidof(gid, sid):
    return str(sid) if str(gid) in ("1", "", "None") else f"{gid}:{sid}"

MSG = {}

def snort3(line):
    if '"sid"' not in line:
        return None
    j = json.loads(line)
    MSG.setdefault(sidof(j.get("gid", 1), j.get("sid")), j.get("msg", ""))
    return (snort_ts(j.get("timestamp", ""), yfirst=True), sidof(j.get("gid", 1), j.get("sid")),
            PROTO.get(str(j.get("proto", "")).upper(), 0), j.get("src_addr", ""), j.get("src_port", ""),
            j.get("dst_addr", ""), j.get("dst_port", ""))

def snort2(line):
    p = line.rstrip("\n").split(",")
    if len(p) < 8:
        return None
    return (snort_ts(p[0]), sidof(p[1].strip(), p[2].strip()), PROTO.get(p[3].strip().upper(), 0),
            p[4].strip(), p[5].strip(), p[6].strip(), p[7].strip())

def suricata(line):
    if '"alert"' not in line:
        return None
    j = json.loads(line)
    if j.get("event_type") != "alert":
        return None
    a = j.get("alert") or {}
    MSG.setdefault(sidof(a.get("gid", 1), a.get("signature_id")), a.get("signature", ""))
    return (iso_ts(j.get("timestamp", "")), sidof(a.get("gid", 1), a.get("signature_id")),
            PROTO.get(str(j.get("proto", "")).upper(), 0), j.get("src_ip", ""), j.get("src_port", ""),
            j.get("dest_ip", ""), j.get("dest_port", ""))

EVENTS = []                            # mmt: the events of the last alert parsed, for mmt_events.tsv.gz

def mmt_json(line):
    """The event JSON at the end of an MMT line; the description before it may hold '{' (printed digits kept)."""
    dec = json.JSONDecoder(parse_float=str)
    i = line.find("{")
    while i != -1:
        try:
            j, end = dec.raw_decode(line, i)
            if isinstance(j, dict) and not line[end:].strip():
                return j
        except ValueError:
            pass
        i = line.find("{", i + 1)
    raise ValueError("no event JSON in MMT line")

def mmt(line):
    m = re.search(r',(\d+),"detected"', line)
    if not m:
        return None
    j = mmt_json(line)
    fr = j.pop("_frame", None)         # mmt_frames.py: tuple of the frame the alert fired on (#120)
    fc = str(fr.get("counter", "")) if fr else None
    EVENTS[:] = [(k, str(v.get("counter", "")), str(v.get("timestamp", "")),
                  "1" if fc is not None and str(v.get("counter", "")) == fc else "0")
                 for k, v in j.items() if isinstance(v, dict)]
    attrs, ts = {}, 0.0
    for v in j.values():
        ts = max(ts, float(v.get("timestamp", 0) or 0))
        for a in v.get("attributes", []):
            attrs.setdefault(a[0], a[1])
    def pick(*names):
        for n in names:
            v = attrs.get(n)
            if v not in (None, ""):
                return v
        return ""
    if any(k.startswith("tcp.") for k in attrs): pr = 6
    elif any(k.startswith("udp.") for k in attrs): pr = 17
    elif any(k.startswith("icmp.") for k in attrs): pr = 1
    else: pr = pick("ip.proto") or 0
    if fr and fr.get("src"):
        return (f"{ts:.6f}", m.group(1), fr.get("proto") or pr, fr["src"], fr.get("sport", ""), fr["dst"], fr.get("dport", ""))
    return (f"{ts:.6f}", m.group(1), pr, pick("ip.src"), pick("tcp.src_port", "udp.src_port"),
            pick("ip.dst"), pick("tcp.dest_port", "udp.dest_port"))

def main():
    eng, path, out = sys.argv[1:4]
    paths = [path] + sys.argv[4:]
    parse = {"snort": snort3, "snort2": snort2, "suricata": suricata, "mmt": mmt}[eng]
    os.makedirs(out, exist_ok=True)
    for p in paths:
        if not os.path.exists(p):
            print(f"alerts {eng}: no alert file {p}", file=sys.stderr)
            open(p, "w").close()
    def lines():
        for p in paths:
            with open(p, errors="replace") as f:
                yield from f
    counts, tuples, bad = Counter(), Counter(), 0
    first, rest = {}, []
    row = 0
    evs = gzip.open(os.path.join(out, "mmt_events.tsv.gz"), "wt", compresslevel=1) if eng == "mmt" else contextlib.nullcontext()
    with gzip.open(os.path.join(out, "alerts.tsv.gz"), "wt", compresslevel=1) as w, evs as ev:
        if ev:
            ev.write("alert_row\tsid\tevent\tcounter\ttimestamp\ttuple_frame\n")
        for line in lines():
            try:
                r = parse(line)
            except (ValueError, KeyError, IndexError):
                bad += 1
                continue
            if r is None:
                continue
            r = tuple("" if x is None else str(x) for x in r)
            w.write("\t".join(r) + "\n")
            row += 1
            if ev:
                for e in EVENTS:
                    ev.write(f"{row}\t{r[1]}\t" + "\t".join(e) + "\n")
            counts[r[1]] += 1
            if r[1] not in first:
                first[r[1]] = r
            elif len(rest) < 50:
                rest.append(r)
            tuples[(r[1], f"{r[3]}-{r[5]}-{r[4]}-{r[6]}-{r[2]}")] += 1
    key = lambda s: (0, int(s)) if s.isdigit() else (1, s)
    with open(os.path.join(out, "counts_raw.tsv"), "w") as f:
        for sid in sorted(counts, key=key):
            f.write(f"{sid}\t{counts[sid]}\n")
    with open(os.path.join(out, "tuples.tsv"), "w") as f:
        for (sid, t), c in sorted(tuples.items()):
            f.write(f"{sid}\t{t}\t{c}\n")
    with open(os.path.join(out, "msgs.tsv"), "w") as f:
        for sid in sorted(counts, key=key):
            f.write(f"{sid}\t{MSG.get(sid, '').replace(chr(9), ' ')}\n")
    samp = [first[s] for s in sorted(first, key=lambda s: -counts[s])][:50]
    samp += rest[: 50 - len(samp)]
    with open(os.path.join(out, "sample.tsv"), "w") as f:
        f.write("ts_utc\tsid\tproto\tsrc\tsport\tdst\tdport\tmsg\n")
        for r in samp:
            f.write("\t".join(r) + "\t" + MSG.get(r[1], "").replace(chr(9), " ") + "\n")
    print(f"alerts {eng}: alerts={sum(counts.values())} sids={len(counts)} tuples={len(tuples)} bad={bad}")

main()
