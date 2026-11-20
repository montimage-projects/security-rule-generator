#!/usr/bin/env python3
# Flow-level scoring for the FULL-pcap run.
# Reads per-pcap observed flow keys (full/tuples/*.tuples), the dataset's
# labels.tsv, and each engine's aggregated alert tuples
# (full/out/<eng>/<name>/tuples.tsv: sid, tuple, count).
# Alert tuples with proto not in {6,17} are normalized to (src,dst,0,0,0),
# matching CICFlowMeter's proto-0 convention for unflowed packets.
import json, os, re, glob, csv, sys
E = os.path.expanduser("~/workspace/montimage-projects/security-rule-generator-tii/experiments/tii-ssrc-23")
F = f"{E}/full"
TD = f"{F}/tuples"; LBL = f"{E}/eval/flow-truth/labels.tsv"
BENIGN = {"Audio", "Background", "Text", "Video", "Benign", "Normal"}

def norm(t):
    a = t.split("-")
    if len(a) == 5 and (a[4] not in ("6", "17") or (a[2] == "0" and a[3] == "0")):
        return f"{a[0]}-{a[1]}-0-0-0"
    return t

pcaps = {}
for fn in sorted(os.listdir(TD)):
    if fn.endswith(".tuples"):
        with open(f"{TD}/{fn}") as f:
            pcaps[fn[:-7]] = set(x.strip() for x in f if x.strip())
union = set().union(*pcaps.values())
print(f"pcaps={len(pcaps)} union_tuples={len(union)}", file=sys.stderr)

lab = {}
with open(LBL) as f:
    for row in csv.reader(f, delimiter="\t"):
        if len(row) < 4 or row[0] not in union:
            continue
        lab.setdefault(row[0], set()).add((row[2].strip(), row[3].strip()))
print(f"labeled_in_scope={len(lab)}", file=sys.stderr)

def rev(t):
    a = t.split("-")
    return f"{a[1]}-{a[0]}-{a[3]}-{a[2]}-{a[4]}" if len(a) == 5 else t

def alert_tuples(path):
    if not os.path.exists(path):
        return
    with open(path, errors="replace") as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) >= 2:
                yield p[0], norm(p[1])

w = csv.writer(open(f"{F}/flow_matrix_full.csv", "w"))
w.writerow(["pcap", "label", "engine", "detected", "missed", "fp_benign"])
detail = open(f"{F}/missed_flows_full.txt", "w")
for name, tups in sorted(pcaps.items()):
    flows = {t: lab.get(t) or lab.get(rev(t)) for t in tups}
    idx4, idx3, idx2 = {}, {}, {}
    for t in tups:
        for c in (t, rev(t)):
            a = c.split("-")
            if len(a) != 5:
                continue
            idx4.setdefault((a[0], a[1], a[3], a[4]), set()).add(t)
            idx3.setdefault((a[0], a[1], a[4]), set()).add(t)
            idx2.setdefault((a[0], a[1]), set()).add(t)
    det = {e: set() for e in ("snort", "suricata", "mmt")}
    for eng in ("snort", "suricata"):
        for sid, t in alert_tuples(f"{F}/out/{eng}/{name}/tuples.tsv"):
            for c in (t, rev(t)):
                if c in flows:
                    det[eng].add(c)
    for prop, t in alert_tuples(f"{F}/out/mmt/{name}/tuples.tsv"):
        a = t.split("-")
        if len(a) != 5 or a[0] == "?" or a[1] == "?":
            continue
        if a[4] != "0" and a[3] != "0":
            cand = idx4.get((a[0], a[1], a[3], a[4]), set()) | \
                   idx4.get((a[1], a[0], a[3], a[4]), set())
        elif a[4] != "0":
            cand = idx3.get((a[0], a[1], a[4]), set()) | \
                   idx3.get((a[1], a[0], a[4]), set())
        else:
            cand = idx2.get((a[0], a[1]), set()) | \
                   idx2.get((a[1], a[0]), set())
        det["mmt"] |= cand
    agg = {}
    for t, l in flows.items():
        if not l:
            lbl = "UNLABELED"; atk = None
        else:
            lbl = "|".join(sorted(s for _, s in l))
            atk = not all(ty in BENIGN for ty, _ in l)
        for e in det:
            k = (lbl, e); a = agg.setdefault(k, [0, 0, 0])
            if t in det[e]:
                if atk:
                    a[0] += 1
                elif atk is False:
                    a[2] += 1
            elif atk:
                a[1] += 1
        if atk is None:
            detail.write(f"{name}\tUNLABELED\t{t}\n")
        elif atk and t not in det["snort"]:
            detail.write(f"{name}\t{lbl}\t{t}\n")
    for (lbl, e), (tp, fn, fp) in sorted(agg.items()):
        w.writerow([name, lbl, e, tp, fn, fp])
detail.close()
print("done", file=sys.stderr)
