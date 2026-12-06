#!/usr/bin/env python3
"""pilot-pcaps per_sid.csv from runs/<ruleset>/<capture>/counts.tsv (sid technique from hits/rule files map)."""
import csv, glob, os, sys, re
runs, out, sidmap = sys.argv[1:4]
m = {tuple(k.split(":")): v for k, v in (l.rstrip("\n").split("\t") for l in open(sidmap))}
rows = []
for rs in ("snort", "suricata", "mmt"):
    for f in sorted(glob.glob(f"{runs}/{rs}/*/counts.tsv")):
        cap = os.path.basename(os.path.dirname(f))
        for r in csv.DictReader(open(f), delimiter="\t"):
            if int(r["alerts"] or 0) <= 0: continue
            rows.append([rs, cap, r["sid"], m.get((rs, r["sid"]), ""), r["alerts"], r["on_P"], r["off_flow"], r["P_flows_strict"]])
with open(out, "w", newline="") as w:
    cw = csv.writer(w, lineterminator="\n"); cw.writerow(["ruleset", "capture", "sid", "sid_technique", "alerts", "on_P", "off_flow", "P_flows_strict"]); cw.writerows(rows)
print(len(rows))
