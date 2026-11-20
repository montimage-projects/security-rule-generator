#!/usr/bin/env python3
# Compare flow-level results: our rules vs community rulesets.
# Reads full/flow_matrix_full.csv (ours) and full/flow_matrix_comm.csv (community).
import csv, collections, sys

F = "/home/montimage/workspace/montimage-projects/security-rule-generator-tii/experiments/tii-ssrc-23/full"

def load(path):
    per = collections.defaultdict(lambda: collections.defaultdict(lambda: [0,0,0]))
    for r in csv.DictReader(open(path)):
        l = r["label"]
        if l == "UNLABELED":
            continue
        d, m, f = int(r["detected"]), int(r["missed"]), int(r["fp_benign"])
        for i, v in enumerate((d, m, f)):
            per[l][r["engine"]][i] += v
    return per

ours = load(f"{F}/flow_matrix_full.csv")
comm = load(f"{F}/flow_matrix_comm.csv")

labels = sorted(set(ours) | set(comm))
print("subtype".ljust(42), "ours-sno".ljust(12), "comm-sno".ljust(12),
      "ours-sur".ljust(12), "comm-sur".ljust(12), "ours-mmt".ljust(12))
for l in labels:
    def rec(dic, e):
        d, m, f = dic[l][e]
        return f"{d/(d+m):.3f}|{f}" if d+m+f else "-"
    benign = all(k.split("|")[0] in ("Audio","Background","Text","Video") for k in [l])
    row = l[:40].ljust(42)
    row += rec(ours,"snort").ljust(12) + rec(comm,"snort-comm").ljust(12)
    row += rec(ours,"suricata").ljust(12) + rec(comm,"suricata-comm").ljust(12)
    row += rec(ours,"mmt").ljust(12)
    print(row)

# macro
for src, name, engines in ((ours,"OURS",("snort","suricata","mmt")),
                           (comm,"COMM",("snort-comm","suricata-comm"))):
    cls = collections.defaultdict(lambda: collections.defaultdict(lambda:[0,0,0]))
    for l in labels:
        c = l.split("|")[0].split()[0]
        for e in engines:
            for i,v in enumerate(src[l][e]): cls[c][e][i]+=v
    print(f"\n=== {name} macro recall / benign-FP ===")
    for c in ("DoS","Bruteforce","Information","Mirai","Video","Audio","Text","Background"):
        row=c.ljust(14)
        for e in engines:
            d,m,f=cls[c][e]
            row+=f"{e}: r={d/(d+m):.3f}({d}/{d+m}) fp={f}  " if d+m or f else f"{e}: -  "
        print(row)
