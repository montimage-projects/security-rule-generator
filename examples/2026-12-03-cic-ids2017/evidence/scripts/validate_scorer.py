#!/usr/bin/env python3
"""Validate score.py before any engine is scored, with synthetic alert tables.

  oracle-orig  one alert per malicious flow of the original labels, at minute + 30 s (inside the flow
               window), every second alert with the 5-tuple reversed
  oracle-cns   one alert per malicious (non-attempted) CNS2022 flow, at start + duration/2, every
               second alert reversed
  null         no alert
Expected: oracle-orig scores TPR 1 on orig strict, oracle-cns TPR 1 on cns strict, null TPR 0 / TNR 1.
Any FP of an oracle is a benign flow that shares the 5-tuple and window of a malicious one (label
collision), and the cross scores (oracle-cns on orig, oracle-orig on cns) measure how far the two label
sets agree. Writes $CIC_EXP/out/<oracle>/thursday/{alerts.tsv.gz,status} and runs score.py on each;
summary in evidence/labels/scorer_validation.csv.
"""
import csv, gzip, os, subprocess, sys
E = os.environ.get("CIC_EXP", os.path.expanduser("~/experiments/cic-ids2017"))
B = os.environ.get("CIC_BUNDLE", os.path.join(E, "repo/examples/2026-12-03-cic-ids2017"))
HERE = os.path.dirname(os.path.abspath(__file__))
P = {"tcp": 6}

def make(name, src_ls, keep):
    od = os.path.join(E, "out", name, "thursday"); os.makedirs(od, exist_ok=True)
    n = 0
    with gzip.open(os.path.join(od, "alerts.tsv.gz"), "wt") as w:
        if src_ls:
            with gzip.open(os.path.join(E, "labels", f"{src_ls}.tsv.gz"), "rt") as fh:
                for line in fh:
                    s, sp, d, dp, pr, t0, t1, lab, cls, att = line.rstrip("\n").split("\t")
                    if not keep(cls, att):
                        continue
                    t0, t1 = float(t0), float(t1)
                    t = t0 + 30 if src_ls == "orig" else t0 + (t1 - t0) / 2
                    if n % 2:
                        s, d, sp, dp = d, s, dp, sp
                    w.write(f"{t:.6f}\t9{n % 10}\t{pr}\t{s}\t{sp}\t{d}\t{dp}\n"); n += 1
    with open(os.path.join(od, "status"), "w") as f:
        f.write(f"ruleset={name}\tname=thursday\tpcap=synthetic\nrc=0\tanalyzed={n}\tseconds=0\n")
    return n

def main():
    runs = {"oracle-orig": make("oracle-orig", "orig", lambda c, a: c != "benign"),
            "oracle-cns": make("oracle-cns", "cns", lambda c, a: c != "benign" and a in ("-1", "")),
            "null": make("null", None, None)}
    rows = []
    for r, n in runs.items():
        subprocess.run([sys.executable, "-I", os.path.join(HERE, "score.py"), r], check=True, stdout=subprocess.DEVNULL)
        for x in csv.DictReader(open(os.path.join(E, "score-parts", f"{r}.scores.csv"))):
            rows.append([r, n, x["labelset"], x["attribution"], x["malicious_flows"], x["benign_flows"], x["TP"], x["FP"],
                         x["TPR"], x["TNR"], x["alerts_off_flow_strict"]])
    os.makedirs(os.path.join(B, "evidence", "labels"), exist_ok=True)
    with open(os.path.join(B, "evidence", "labels", "scorer_validation.csv"), "w", newline="") as f:
        cw = csv.writer(f)
        cw.writerow(["synthetic_run", "alerts", "labelset", "attribution", "malicious_flows", "benign_flows", "TP", "FP", "TPR", "TNR", "alerts_off_flow_strict"])
        cw.writerows(rows)
    for r in rows:
        print(*r, sep="\t")
    ok = all(float(r[8]) == 1.0 for r in rows if (r[0], r[2], r[3]) in (("oracle-orig", "orig", "strict"), ("oracle-cns", "cns", "strict")))
    ok &= all(r[6] == "0" and r[7] == "0" for r in rows if r[0] == "null")
    print("VALIDATION", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)

main()
