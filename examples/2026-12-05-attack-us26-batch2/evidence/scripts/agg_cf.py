#!/usr/bin/env python3
"""Cross-fire aggregation (batch-2 refresh, 2026-12-06): cf_tab long table -> per-engine sid x trace matrices,
hits.csv (same / related / cross / benign-trace) and summary.csv, in the format of the 2026-12-05 evidence.
Usage: agg_cf.py <crossfire_long.tsv> <old crossfire dir (labels)> <bundle dir> <out dir> [shared labels]"""
import csv, glob, os, re, sys
from collections import defaultdict
cf, old, bundle, out = sys.argv[1:5]
os.makedirs(out, exist_ok=True)
# trace metadata (source, lab_dir, trace, label, technique) from the previous matrices
meta = {}
for eng in ("snort", "suricata", "mmt"):
    for r in csv.DictReader(open(f"{old}/{eng}_matrix.csv")):
        pre = "b2__" if r["source"] == "batch2" else "pilot__"
        meta[pre + r["trace"].replace("/", "__")] = (r["source"], r["lab_dir"], r["trace"], r["label"], r["technique"])
SHARED = {  # new shared real-protocol traces (lab/shared/<lab>/out/<mode>.pcap)
    "forced-auth": {"benign": None, "wan-benign": None, "*": "T1187"},
    "samba-ad": {"benign": None, "dcsync": "T1003.006", "dcsync-nopriv": "T1003.006", "psexec": "T1569.002",
                 "qwinsta": "T1033", "trust-discovery": "T1482", "share-removal": "T1070.005"},
    "loic": {"benign": None, "*": "T1498.001"},
    "benign-noise": {"*": None},
}
def shared_meta(name):
    m = re.match(r"b2__shared__([^_]+(?:-[^_]+)*)__out__(.+)\.pcap$", name)
    lab, mode = m.group(1), m.group(2)
    t = SHARED[lab].get(mode, SHARED[lab].get("*"))
    return ("batch2", "shared", f"shared/{lab}/out/{mode}.pcap", "benign" if t is None else "attack", t or "")
# sid -> technique
def tech_of_file(fn):
    m = re.search(r"(T\d{4}(?:\.\d{3})?)", os.path.basename(fn)); return m.group(1) if m else ""
sidtech = {}
def rule_sids(path):
    s = []
    for l in open(path, errors="replace"):
        if l.lstrip().startswith("#"): continue
        s += re.findall(r"\bsid\s*:\s*(\d+)", l)
    return s
for eng, d in (("snort", "rules"), ("suricata", "rules-suricata")):
    for fn in glob.glob(f"{bundle}/{d}/*.rules"):
        for s in rule_sids(fn): sidtech[(eng, s)] = tech_of_file(fn)
for r in csv.DictReader(open(f"{old}/hits.csv")):   # MMT xml carry no technique in the name: previous mapping
    sidtech.setdefault((r["engine"], r["sid"]), r["sid_technique"])
mmt_tech_fallback = {}
for fn in glob.glob(f"{bundle}/mmt-rules/*.xml"):
    pid = re.search(r'property_id="(\d+)"', open(fn).read()).group(1)
    m = re.search(r"T\d{4}(?:\.\d{3})?", open(fn).read()); mmt_tech_fallback[pid] = m.group(0) if m else ""
for pid, t in mmt_tech_fallback.items(): sidtech.setdefault(("mmt", pid), t)
loaded = {"snort": [], "suricata": [], "mmt": []}
loaded["snort"] = sorted(set(rule_sids(f"{bundle}/evidence/replay/snort.rules")), key=int)
loaded["suricata"] = sorted(set(rule_sids(f"{bundle}/evidence/replay/suricata.rules")), key=int)
loaded["mmt"] = sorted({re.search(r'property_id="(\d+)"', open(f).read()).group(1) for f in glob.glob(f"{bundle}/mmt-rules/*.xml")}, key=int)
noalert = {e: {s for f in glob.glob(f"{bundle}/{d}/*.rules") for l in open(f) if not l.lstrip().startswith("#") and "noalert" in l for s in re.findall(r"\bsid\s*:\s*(\d+)", l)}
           for e, d in (("snort", "rules"), ("suricata", "rules-suricata"))}
noalert["mmt"] = set()
# long table
runs = defaultdict(dict); counts = defaultdict(lambda: defaultdict(int))
for r in csv.DictReader(open(cf), delimiter="\t"):
    runs[r["engine"]][r["trace"]] = (r["rc"], r["analyzed"])
    if r["sid"]: counts[(r["engine"], r["trace"])][r["sid"]] += int(r["alerts"])
def base(t): return re.sub(r"\(.*", "", t).split(".")[0]
REL = {("T1499.002", "T1557.003"), ("T1557.003", "T1499.002"), ("T1586.001", "T1210(pilot web)"), ("T1595.002", "T1046")}
def klass(st, label, tt):
    if label != "attack": return "benign-trace"
    tt0 = re.sub(r"\(.*", "", tt)
    if st == tt0: return "same"
    if base(st) == base(tt0) or ({base(st), base(tt0)} <= {"T1498", "T1499"}) or (st, tt) in REL: return "related"
    return "cross"
hits = []; summ = []
for eng in ("snort", "suricata", "mmt"):
    names = sorted(runs[eng], key=lambda n: (0 if n.startswith("b2__") else 1, n))
    sids = loaded[eng]
    with open(f"{out}/{eng}_matrix.csv", "w", newline="") as w:
        cw = csv.writer(w, lineterminator="\n"); cw.writerow(["source", "lab_dir", "trace", "label", "technique", "rc", "packets"] + [f"sid_{s}" for s in sids])
        for n in names:
            m = meta.get(n) or shared_meta(n)
            rc, an = runs[eng][n]
            cw.writerow(list(m) + [rc, an] + [counts[(eng, n)].get(s, 0) for s in sids])
            for s, a in sorted(counts[(eng, n)].items(), key=lambda x: int(x[0])):
                if a <= 0: continue
                st = sidtech.get((eng, s), "")
                hits.append([eng, s, st, m[0], m[2], m[3], m[4], a, klass(st, m[3], m[4])])
    fired = {h[1] for h in hits if h[0] == eng}
    eh = [h for h in hits if h[0] == eng]
    c = lambda k: sum(1 for h in eh if h[8] == k)
    summ.append({"engine": eng, "rules_loaded": len(sids), "traces": len(names),
                 "replays_rc0": sum(1 for n in names if runs[eng][n][0] == "0"), "alerting_sids_fired": len(fired),
                 "silent_sids": " ".join(s for s in sids if s not in fired),
                 "silent_noalert_helpers": " ".join(s for s in sids if s not in fired and s in noalert[eng]),
                 "hits_same": c("same"), "hits_related": c("related"), "hits_cross": c("cross"),
                 "hits_on_benign_traces": c("benign-trace"), "alerts_on_benign_traces": sum(h[7] for h in eh if h[8] == "benign-trace")})
with open(f"{out}/hits.csv", "w", newline="") as w:
    cw = csv.writer(w, lineterminator="\n"); cw.writerow(["engine", "sid", "sid_technique", "source", "trace", "trace_label", "trace_technique", "alerts", "class"]); cw.writerows(hits)
with open(f"{out}/summary_counts.csv", "w", newline="") as w:
    cw = csv.DictWriter(w, fieldnames=list(summ[0]), lineterminator="\n"); cw.writeheader(); cw.writerows(summ)
for s in summ: print(s)
