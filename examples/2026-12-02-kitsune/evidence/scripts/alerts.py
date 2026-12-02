#!/usr/bin/env python3
"""Stream one engine's raw alert log into a compact per-alert table, plus the
TII-style aggregates, so the raw log (GBs on floods) can be deleted.

Usage: alerts.py {snort|suricata|mmt} <raw alert file> <out dir>

Writes <out>/alerts.tsv.gz with one row per alert:
  pkt  ts  sid  proto  src  sport  dst  dport  smac  dmac  arp_sip  arp_tip
pkt is the 1-based packet number (Snort pkt_num, Suricata pcap_cnt) or "-" for
MMT, which reports incidents with a trace timestamp but no packet number.
Also counts.tsv (sid, alerts), tuples.tsv (sid, tuple, alerts), sample.txt.
"""
import gzip, json, os, re, sys
from collections import Counter

PROTO = {"TCP": 6, "UDP": 17, "ICMP": 1, "ICMPV6": 58, "ICMP6": 58, "GRE": 47, "SCTP": 132, "ARP": "arp"}
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
MAC = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")

KEEP_GIDS = {g for g in os.environ.get("ALERT_GIDS", "").split(",") if g}

def snort(j):
    if KEEP_GIDS and str(j.get("gid")) not in KEEP_GIDS:
        return None
    sid = j.get("sid") if str(j.get("gid", 1)) == "1" else f'{j.get("gid")}:{j.get("sid")}'   # built-in gids reuse sids
    return (j.get("pkt_num", "-"), j.get("timestamp", ""), sid,
            PROTO.get(str(j.get("proto", "")).upper(), 0), j.get("src_addr", ""), j.get("src_port", ""),
            j.get("dst_addr", ""), j.get("dst_port", ""), j.get("eth_src", ""), j.get("eth_dst", ""), "", "")

def suricata(j):
    if j.get("event_type") != "alert":
        return None
    a = j.get("alert") or {}
    return (j.get("pcap_cnt", "-"), j.get("timestamp", ""), a.get("signature_id"),
            PROTO.get(str(j.get("proto", "")).upper(), 0), j.get("src_ip", ""), j.get("src_port", ""),
            j.get("dest_ip", ""), j.get("dest_port", ""), "", "", "", "")

def mmt_row(line):
    m = re.search(r',(\d+),"detected"', line)
    if not m:
        return None
    try:
        j = json.loads(line[line.find("{"):])
    except ValueError:
        return ("bad",)
    attrs, ts = {}, 0.0
    for v in j.values():
        ts = max(ts, float(v.get("timestamp", 0) or 0))
        for a in v.get("attributes", []):
            attrs.setdefault(a[0], a[1])
    g = attrs.get
    def pick(*names):
        for n in names:
            v = g(n)
            if v not in (None, ""):
                return v
        return ""
    sport = pick("tcp.src_port", "udp.src_port")
    dport = pick("tcp.dest_port", "udp.dest_port")
    if any(k.startswith("tcp.") for k in attrs): pr = 6
    elif any(k.startswith("udp.") for k in attrs): pr = 17
    elif any(k.startswith("icmp.") for k in attrs): pr = 1
    elif any(k.startswith("arp.") for k in attrs): pr = "arp"
    else: pr = pick("ip.proto") or 0
    src, dst = pick("ip.src"), pick("ip.dst")
    smac = pick("ethernet.src", "eth.src", "arp.ar_sha")
    dmac = pick("ethernet.dst", "eth.dst", "arp.ar_tha")
    asip, atip = pick("arp.ar_sip"), pick("arp.ar_tip")
    return ("-", ts, m.group(1), pr, src, sport, dst, dport, smac, dmac, asip, atip)

def main():
    eng, path, out = sys.argv[1:4]
    os.makedirs(out, exist_ok=True)
    if not os.path.exists(path):
        print(f"alerts {eng}: no alert file {path}", file=sys.stderr)
        open(path, "w").close()
    counts, tuples, sample, bad = Counter(), Counter(), [], 0
    with open(path, errors="replace") as f, gzip.open(os.path.join(out, "alerts.tsv.gz"), "wt", compresslevel=1) as w:
        for line in f:
            if eng == "mmt":
                r = mmt_row(line)
            else:
                if '"sid"' not in line and '"alert"' not in line:
                    continue
                try:
                    j = json.loads(line)
                except ValueError:
                    bad += 1
                    continue
                r = snort(j) if eng == "snort" else suricata(j)
            if r is None:
                continue
            if r == ("bad",):
                bad += 1
                continue
            w.write("\t".join("" if x is None else str(x) for x in r) + "\n")
            sid = str(r[2])
            counts[sid] += 1
            tuples[(sid, f"{r[4]}-{r[6]}-{r[5]}-{r[7]}-{r[3]}")] += 1
            if len(sample) < 50:
                sample.append(line.rstrip())
    with open(os.path.join(out, "counts.tsv"), "w") as f:
        for sid, c in sorted(counts.items(), key=lambda x: int(x[0]) if x[0].isdigit() else 0):
            f.write(f"{sid}\t{c}\n")
    with open(os.path.join(out, "tuples.tsv"), "w") as f:
        for (sid, t), c in sorted(tuples.items()):
            f.write(f"{sid}\t{t}\t{c}\n")
    with open(os.path.join(out, "sample.txt"), "w") as f:
        f.write("\n".join(sample) + ("\n" if sample else ""))
    print(f"alerts {eng}: alerts={sum(counts.values())} sids={len(counts)} tuples={len(tuples)} bad={bad}")

main()
