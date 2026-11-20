#!/usr/bin/env python3
# Build results_full_matrix.csv (engine,pcap,rule_id,alerts) from
# full/out/<eng>/<name>/counts.tsv, plus per-job run stats.
import os, csv, sys
F = os.path.expanduser("~/workspace/montimage-projects/security-rule-generator-tii/experiments/tii-ssrc-23/full")

w = csv.writer(open(f"{F}/results_full_matrix.csv", "w"))
w.writerow(["engine", "pcap", "rule", "alerts"])
stw = csv.writer(open(f"{F}/run_stats.csv", "w"))
stw.writerow(["engine", "pcap", "rc", "analyzed", "seconds", "alerts_total"])
for eng in ("snort", "suricata", "mmt"):
    d = f"{F}/out/{eng}"
    if not os.path.isdir(d):
        continue
    for name in sorted(os.listdir(d)):
        od = f"{d}/{name}"
        total = 0
        cf = f"{od}/counts.tsv"
        if os.path.exists(cf):
            for line in open(cf):
                sid, c = line.rstrip("\n").split("\t")[:2]
                total += int(c)
                w.writerow([eng, name, sid, c])
        rc = an = sec = ""
        sf = f"{od}/status"
        if os.path.exists(sf):
            for line in open(sf):
                if line.startswith("rc="):
                    for kv in line.rstrip("\n").split("\t"):
                        k, _, v = kv.partition("=")
                        if k == "rc": rc = v
                        elif k == "analyzed": an = v
                        elif k == "seconds": sec = v
        stw.writerow([eng, name, rc, an, sec, total])
print("matrix written", file=sys.stderr)
