#!/usr/bin/env python3
# Post-hoc diagnosis, not tuning (#95): run once on the Kitsune execute parts, after the blind rules were
# scored, to bound what a learned IP-MAC binding and host tainting could add. Its numbers (e.g. Video Injection
# binary AUC 0.888) are post-hoc and never validated a rule; the learn-then-detect rules of #95 were validated on
# cyberlab labs (examples/2026-12-04-learn-then-detect/). Logic copied unchanged (only this header was added) from lg-remote
# ~/experiments/kitsune/whatif.py; it reads that run's inputs under ~/experiments/kitsune/ (captures.tsv,
# pkts/<capture>.tsv.gz, out/<ruleset>/<capture>/alerts.tsv.gz), which are not committed.
"""What-if upper bounds (post-hoc diagnosis, not tuning). Per capture:
A) IP-MAC binding: learn ip->MACs (as src and dst) on the train part (idx < split); in the execute part flag a
   packet whose (ip.src, eth.src) or (ip.dst, eth.dst) binding was never seen for a known IP.
B) Host taint: after the first execute-part alert of ruleset R naming host H, flag every later packet from/to H.
"""
import csv, gzip, os, sys
from collections import defaultdict
EXP = os.path.expanduser("~/experiments/kitsune")
def labels(p):
    out = []
    for line in open(p):
        v = line.strip().split(",")[-1].strip().strip('"')
        if v in ("0", "1", "0.0", "1.0"): out.append(int(float(v)))
    return out
def auc(tp, fn, fp, tn):
    tpr = tp / (tp + fn) if tp + fn else 0; fpr = fp / (fp + tn) if fp + tn else 0
    return tpr, fpr, (tpr + 1 - fpr) / 2
only = sys.argv[1:]
print("capture\tmethod\ttpr\tfpr\tauc")
for c in csv.DictReader(open(os.path.join(EXP, "captures.tsv")), delimiter="\t"):
    if only and c["name"] not in only: continue
    lab, split = labels(c["labels"]), int(c["split"])
    tbl = os.path.join(EXP, "pkts", c["name"] + ".tsv.gz")
    # B) first alert time per host, per ruleset
    taint = {}
    for rs in ("snort", "suricata", "mmt"):
        p = os.path.join(EXP, "out", rs, c["name"], "alerts.tsv.gz")
        first = {}
        if os.path.exists(p):
            with gzip.open(p, "rt") as f:
                rows = [l.rstrip("\n").split("\t") for l in f]
            need = {int(r[0]) for r in rows if r[0] not in ("-", "")}
            ts_of = {}
            if need:
                with gzip.open(tbl, "rt") as f:
                    for l in f:
                        r = l.split("\t", 7)
                        if int(r[0]) in need: ts_of[int(r[0])] = (float(r[1]), r[4], r[5])
            for r in rows:
                if r[0] not in ("-", ""):
                    t = ts_of.get(int(r[0]))
                    if not t: continue
                    ts, hosts = t[0], [t[1], t[2]]
                else:
                    ts = float(r[1] or 0); hosts = [r[4], r[6], r[10] if len(r) > 10 else ""]
                for h in hosts:
                    if h and (h not in first or ts < first[h]): first[h] = ts
        taint[rs] = first
    learned = defaultdict(set)
    cnt = defaultdict(lambda: [0, 0, 0, 0])
    with gzip.open(tbl, "rt") as f:
        for l in f:
            r = l.rstrip("\n").split("\t")
            i = int(r[0]); es, ed, s, d = r[2].lower(), r[3].lower(), r[4], r[5]
            if i < split:
                if s and es: learned[s].add(es)
                if d and ed: learned[d].add(ed)
                continue
            y = lab[i - 1] if i <= len(lab) else 0
            ts = float(r[1])
            dets = {"A_ipmac_binding": bool((s in learned and es and es not in learned[s]) or (d in learned and ed and ed not in learned[d]))}
            for rs, first in taint.items():
                dets["B_taint_" + rs] = any(h in first and ts >= first[h] and first[h] >= 0 for h in (s, d) if h)
            for k, v in dets.items():
                x = cnt[k]
                if y and v: x[0] += 1
                elif y: x[1] += 1
                elif v: x[2] += 1
                else: x[3] += 1
    for k, x in sorted(cnt.items()):
        tpr, fpr, a = auc(*x)
        print(f"{c['name']}\t{k}\t{tpr:.3f}\t{fpr:.4f}\t{a:.3f}", flush=True)
