#!/usr/bin/env python3
"""Parse the two Thursday label sets into one normalised flow table each, and validate them.

Usage: labels.py build            -> $CIC_EXP/labels/{orig,cns}.tsv.gz + evidence/labels/*.csv
       labels.py offsets SYN.tsv   -> evidence/labels/offsets.csv (label time - pcap SYN time)

Label sets
  orig  CIC GeneratedLabelledFlows.zip: Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv
        and Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv (CICFlowMeter 2017).
        Quirks handled: latin-1 en-dash (0x96) in "Web Attack - ..." labels; leading spaces in
        column names; 288,602 all-empty rows at the end of the morning file; d/m/yyyy dates;
        minute-resolution timestamps (no seconds); the afternoon file uses a 12-hour clock
        without AM/PM (1:00..5:04 = 13:00..17:04); local time ADT = UTC-3; exact duplicate rows
        (kept: each CSV row is one flow, as in Asad et al. Table 2).
  cns   Liu et al. CNS2022 thursday.csv (fixed CICFlowMeter). Timestamps with microseconds, UTC.
        "Attempted Category" != -1 marks attack attempts that did not succeed ("- Attempted").

Normalised row: src sport dst dport proto t0 t1 label cls attempted
  t0/t1 are UTC epoch seconds of the flow window. orig: t0 = labelled minute (+3 h), t1 = t0 + 60 +
  duration (the start second is unknown). cns: t0 = timestamp, t1 = t0 + duration.
  cls: benign | web-bruteforce | web-xss | web-sqli | infil-vista-metasploit | infil-mac-cooldisk |
       infil-dropbox-portscan | infil-other (Infiltration on another host outside the CIC windows) |
       infil-portscan (CNS2022 "Infiltration - Portscan", any time), with "-attempted" appended for
       CNS attempted flows. Infiltration steps (CIC schedule, local ADT: Metasploit on Vista 14:19-14:35,
       Cool disk on Mac 14:53-15:00, Dropbox + portscan 15:04-15:45) are assigned by victim host first
       (Mac 192.168.10.25 -> Cool disk; Vista 192.168.10.8 -> Metasploit before 15:04, Dropbox from 15:04),
       because the original labels put 7 Vista->Kali:444 flows at 14:36-14:42, after the listed window.
"""
import csv, gzip, io, os, re, sys, zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone

E = os.environ.get("CIC_EXP", os.path.expanduser("~/experiments/cic-ids2017"))
B = os.environ.get("CIC_BUNDLE", os.path.join(E, "repo/examples/2026-12-03-cic-ids2017"))
DATA = os.environ.get("CIC_DATA", os.path.expanduser("~/datasets/cic-ids2017"))
CNS = os.environ.get("CIC_CNS", os.path.expanduser("~/datasets/cic-ids2017-cns2022/CICIDS2017_improved.zip"))
OUT = os.path.join(B, "evidence", "labels")
ORIG_TZ = 3 * 3600      # CIC labels are local ADT (UTC-3): add 3 h to get UTC
CNS_TZ = 0              # CNS2022 timestamps are UTC (checked by "offsets")
ASAD = {"benign": 456752, "malicious": 2216}
DAY = datetime(2017, 7, 6, tzinfo=timezone.utc).timestamp()

def utc(hh, mm, ss=0.0):
    return DAY + hh * 3600 + mm * 60 + ss

# Infiltration steps (CIC schedule, local ADT), as UTC windows [start, end)
STEPS = [("infil-vista-metasploit", utc(17, 19), utc(17, 36)),
         ("infil-mac-cooldisk", utc(17, 53), utc(18, 1)),
         ("infil-dropbox-portscan", utc(18, 4), utc(18, 46))]
WEB = {"brute force": "web-bruteforce", "xss": "web-xss", "sql injection": "web-sqli"}
PROTO_OK = {0, 1, 6, 17}

MAC, VISTA = "192.168.10.25", "192.168.10.8"
STEP3 = utc(18, 4)

def infil_step(t0, hosts):
    """Infiltration step by victim host, then time: the Mac is step 2 (Cool disk); the Vista is step 1
    (Metasploit) before 15:04 ADT and step 3 (Dropbox + portscan) from 15:04; any other host falls back
    to the CIC schedule windows, else infil-other."""
    if MAC in hosts:
        return "infil-mac-cooldisk"
    if VISTA in hosts:
        return "infil-vista-metasploit" if t0 < STEP3 else "infil-dropbox-portscan"
    return next((n for n, a, b in STEPS if a <= t0 < b), "infil-other")

def classify(label, t0, hosts=()):
    l = label.lower().replace("\x96", "-").replace("–", "-")
    att = l.endswith("- attempted")
    if att:
        l = l[: -len("- attempted")].strip(" -")
    if l == "benign":
        return "benign"
    c = None
    if l.startswith("web attack"):
        c = next((v for k, v in WEB.items() if k in l), "web-other")
    elif l.startswith("infiltration") and "portscan" in l:
        c = "infil-portscan"      # CNS2022 "Infiltration - Portscan" (nmap from the Vista), kept apart
    elif l.startswith("infiltration"):
        c = infil_step(t0, hosts)
    else:
        c = "other:" + l
    return c + ("-attempted" if att else "")

def orig_rows():
    z = zipfile.ZipFile(os.path.join(DATA, "GeneratedLabelledFlows.zip"))
    for part in ("Morning-WebAttacks", "Afternoon-Infilteration"):
        name = next(n for n in z.namelist() if "Thursday" in n and part in n)
        txt = io.TextIOWrapper(z.open(name), encoding="latin-1", newline="")
        rd = csv.reader(txt)
        h = [c.strip() for c in next(rd)]
        ix = {}
        for i, c in enumerate(h):
            ix.setdefault(c, i)
        for r in rd:
            if not any(x.strip() for x in r):
                yield part, None
                continue
            yield part, (r, ix)

def parse_orig_ts(s, afternoon):
    d, t = s.strip().split(" ")
    dd, mo, yy = map(int, d.split("/"))
    p = t.split(":")
    hh, mi = int(p[0]), int(p[1])
    ss = float(p[2]) if len(p) > 2 else 0.0
    if afternoon and hh < 12:
        hh += 12            # 12-hour clock without AM/PM in the afternoon file
    assert (yy, mo, dd) == (2017, 7, 6), s
    return utc(hh, mi, ss) + ORIG_TZ - 0, len(p) > 2   # local naive -> UTC

def num(s, f=float, d=0):
    try:
        return f(s)
    except ValueError:
        return d

def build():
    os.makedirs(os.path.join(E, "labels"), exist_ok=True)
    os.makedirs(OUT, exist_ok=True)
    summ = []      # labelset, item, value
    # ---------------- orig
    blank = Counter(); rows = Counter(); seen = Counter(); fids = Counter(); labs = Counter()
    hours = Counter(); secs = 0; negdur = 0; cls_n = Counter(); span = {}
    hostpairs = defaultdict(Counter)
    with gzip.open(os.path.join(E, "labels", "orig.tsv.gz"), "wt", compresslevel=3) as w:
        for part, x in orig_rows():
            if x is None:
                blank[part] += 1; continue
            r, ix = x
            rows[part] += 1
            seen[tuple(r)] += 1
            fids[r[ix["Flow ID"]]] += 1
            lab = r[ix["Label"]].replace("\x96", "-").strip()
            labs[(part, lab)] += 1
            t0, has_s = parse_orig_ts(r[ix["Timestamp"]], part.startswith("Afternoon"))
            secs += has_s
            hours[(part, int((t0 - DAY) // 3600))] += 1
            dur = num(r[ix["Flow Duration"]]) / 1e6
            if dur < 0:
                negdur += 1; dur = 0
            t1 = t0 + 60 + dur
            pr = num(r[ix["Protocol"]], int, -1)
            src, dst = r[ix["Source IP"]].strip(), r[ix["Destination IP"]].strip()
            sp, dp = num(r[ix["Source Port"]], int), num(r[ix["Destination Port"]], int)
            c = classify(lab, t0, (src, dst))
            cls_n[c] += 1
            a, b = span.get(c, (t0, t0)); span[c] = (min(a, t0), max(b, t0))
            if c != "benign":
                hostpairs[c][f"{src}->{dst}:{dp}/{pr}"] += 1
            w.write(f"{src}\t{sp}\t{dst}\t{dp}\t{pr}\t{t0:.6f}\t{t1:.6f}\t{lab}\t{c}\t-1\n")
    dups = sum(v - 1 for v in seen.values() if v > 1)
    nb = sum(v for (p, l), v in labs.items() if l == "BENIGN"); nm = sum(rows.values()) - nb
    for p in rows:
        summ += [("orig", f"{p}: csv data lines", rows[p] + blank[p]), ("orig", f"{p}: all-empty rows dropped", blank[p]),
                 ("orig", f"{p}: flow rows", rows[p])]
    summ += [("orig", "flow rows (both files)", sum(rows.values())), ("orig", "benign rows", nb), ("orig", "malicious rows", nm),
             ("orig", "Asad Table 2 benign", ASAD["benign"]), ("orig", "Asad Table 2 malicious", ASAD["malicious"]),
             ("orig", "match Asad", int(nb == ASAD["benign"] and nm == ASAD["malicious"])),
             ("orig", "exact duplicate rows (kept)", dups), ("orig", "rows sharing a Flow ID with another row", sum(v for v in fids.values() if v > 1)),
             ("orig", "distinct Flow IDs", len(fids)), ("orig", "timestamps with seconds", secs),
             ("orig", "negative Flow Duration (set to 0)", negdur)]
    with open(os.path.join(OUT, "orig_labels.csv"), "w", newline="") as f:
        cw = csv.writer(f); cw.writerow(["file", "label", "rows"])
        for (p, l), v in sorted(labs.items()):
            cw.writerow([p, l, v])
    with open(os.path.join(OUT, "orig_hours_utc.csv"), "w", newline="") as f:
        cw = csv.writer(f); cw.writerow(["file", "utc_hour", "rows"])
        for (p, h), v in sorted(hours.items()):
            cw.writerow([p, h, v])
    write_cls("orig", cls_n, span, hostpairs)
    # ---------------- cns
    z = zipfile.ZipFile(CNS)
    txt = io.TextIOWrapper(z.open("thursday.csv"), encoding="utf-8", errors="replace", newline="")
    rd = csv.reader(txt); h = [c.strip() for c in next(rd)]
    ix = {}
    for i, c in enumerate(h):
        ix.setdefault(c, i)
    labs = Counter(); cls_n = Counter(); span = {}; hostpairs = defaultdict(Counter); n = 0; fids = Counter(); hours = Counter()
    with gzip.open(os.path.join(E, "labels", "cns.tsv.gz"), "wt", compresslevel=3) as w:
        for r in rd:
            if not any(x.strip() for x in r):
                continue
            n += 1
            ts = r[ix["Timestamp"]].strip()
            t0 = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S.%f" if "." in ts else "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp() + CNS_TZ
            dur = max(0.0, num(r[ix["Flow Duration"]]) / 1e6)
            lab = r[ix["Label"]].strip(); att = r[ix["Attempted Category"]].strip()
            labs[(lab, att)] += 1
            fids[r[ix["Flow ID"]]] += 1
            hours[int((t0 - DAY) // 3600)] += 1
            pr = num(r[ix["Protocol"]], int, -1)
            src, dst = r[ix["Src IP"]].strip(), r[ix["Dst IP"]].strip()
            sp, dp = num(r[ix["Src Port"]], int), num(r[ix["Dst Port"]], int)
            c = classify(lab, t0, (src, dst))
            if att not in ("-1", "") and not c.endswith("-attempted"):
                c += "-attempted"
            cls_n[c] += 1
            a, b = span.get(c, (t0, t0)); span[c] = (min(a, t0), max(b, t0))
            if c != "benign":
                hostpairs[c][f"{src}->{dst}:{dp}/{pr}"] += 1
            w.write(f"{src}\t{sp}\t{dst}\t{dp}\t{pr}\t{t0:.6f}\t{t0 + dur:.6f}\t{lab}\t{c}\t{att}\n")
    att_n = sum(v for (l, a), v in labs.items() if a not in ("-1", ""))
    ben = sum(v for (l, a), v in labs.items() if l == "BENIGN")
    summ += [("cns", "flow rows", n), ("cns", "benign rows", ben), ("cns", "attack rows incl. attempted", n - ben),
             ("cns", "attempted rows (Attempted Category != -1)", att_n),
             ("cns", "malicious rows, attempted -> benign (primary)", n - ben - att_n),
             ("cns", "benign rows, attempted -> benign (primary)", ben + att_n),
             ("cns", "distinct Flow IDs", len(fids))]
    with open(os.path.join(OUT, "cns_labels.csv"), "w", newline="") as f:
        cw = csv.writer(f); cw.writerow(["label", "attempted_category", "rows"])
        for (l, a), v in sorted(labs.items()):
            cw.writerow([l, a, v])
    with open(os.path.join(OUT, "cns_hours_utc.csv"), "w", newline="") as f:
        cw = csv.writer(f); cw.writerow(["utc_hour", "rows"])
        for hh, v in sorted(hours.items()):
            cw.writerow([hh, v])
    write_cls("cns", cls_n, span, hostpairs)
    with open(os.path.join(OUT, "summary.csv"), "w", newline="") as f:
        cw = csv.writer(f); cw.writerow(["labelset", "item", "value"]); cw.writerows(summ)
    for s in summ:
        print(*s, sep="\t")

def write_cls(ls, cls_n, span, hostpairs):
    fmt = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%H:%M:%S")
    loc = lambda t: datetime.fromtimestamp(t - 3 * 3600, timezone.utc).strftime("%H:%M:%S")
    with open(os.path.join(OUT, f"{ls}_classes.csv"), "w", newline="") as f:
        cw = csv.writer(f)
        cw.writerow(["class", "flows", "first_start_utc", "last_start_utc", "first_start_adt", "last_start_adt", "top_endpoints"])
        for c in sorted(cls_n):
            a, b = span[c]
            top = "; ".join(f"{k} x{v}" for k, v in hostpairs[c].most_common(4)) if c != "benign" else ""
            cw.writerow([c, cls_n[c], fmt(a), fmt(b), loc(a), loc(b), top])

def offsets(synfile):
    """synfile: tcpdump SYN (no ACK) lines reduced to 'epoch src sport dst dport'. For each label set,
    TCP flows whose 5-tuple has exactly one SYN in the pcap and one label row:
    delta = label timestamp as written (read as if UTC) - pcap SYN time (UTC).
    Expected: orig in (-10860, -10800] (ADT = UTC-3, truncated to the minute); cns 0."""
    syn = defaultdict(list)
    for line in open(synfile):
        p = line.split()
        if len(p) == 5:
            syn[(p[1], p[2], p[3], p[4])].append(float(p[0]))
    rows = []
    for ls, raw_shift in (("orig", ORIG_TZ), ("cns", CNS_TZ)):
        cnt = Counter(); first = {}
        with gzip.open(os.path.join(E, "labels", f"{ls}.tsv.gz"), "rt") as fh:
            for line in fh:
                p = line.split("\t")
                if p[4] != "6":
                    continue
                k = (p[0], p[1], p[2], p[3]); cnt[k] += 1; first[k] = float(p[5])
        d = []
        for k, t in first.items():
            if cnt[k] == 1 and len(syn.get(k, ())) == 1:
                d.append(t - raw_shift - syn[k][0])     # raw label time (as written) - pcap UTC
        d.sort()
        q = lambda x: d[min(len(d) - 1, int(x * len(d)))] if d else ""
        hist = Counter(round(x / 60) for x in d)
        rows.append([ls, len(d), d[0] if d else "", d[-1] if d else "", q(0.01), q(0.25), q(0.5), q(0.75), q(0.99),
                     "; ".join(f"{k}min:{v}" for k, v in hist.most_common(5))])
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "offsets.csv"), "w", newline="") as f:
        cw = csv.writer(f)
        cw.writerow(["labelset", "matched_tcp_flows", "min_s", "max_s", "p01_s", "p25_s", "median_s", "p75_s", "p99_s", "top_minutes"])
        cw.writerows(rows)
    for r in rows:
        print(*r, sep="\t")

if __name__ == "__main__":
    {"build": lambda: build(), "offsets": lambda: offsets(sys.argv[2])}[sys.argv[1]]()
