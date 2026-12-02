#!/usr/bin/env python3
"""Score alert tables against the dataset's flow labels, per (ruleset, capture).

Usage: score.py [--only <capture>] [--rulesets a,b,...]
Reads  $ATT_EXP/captures.tsv, the flow CSV of each capture (flows.py) and
       $ATT_EXP/out/<ruleset>/<capture>/alerts.tsv.gz (alerts.py).
Writes $ATT_EXP/score-parts/<capture>.{detection,scores}.csv and
       $ATT_EXP/out/<ruleset>/<capture>/counts.tsv (per-sid aggregates, no addresses).

Definitions
  detected   at least one alert with gid 1 (rule alerts) on the capture: the paper's per-incident
             unit. Snort preprocessor/decoder events (gid != 1, written "gid:sid") are counted in
             counts.tsv and alerts_total but never make a capture detected or a flow hit.
  strict     an alert hits a flow when its 5-tuple equals the flow's in either direction (proto,
             addresses, ports) and the alert time lies in the flow's [start-1 s, finish+1 s]
             (both directions merged). 5-tuples are reused in the floods, so the time window picks
             the flow; if several windows contain the alert, each of those flows is hit. If none
             does, the nearest flow with that 5-tuple within 60 s is hit (alerts_near); otherwise
             the alert is off-flow (alerts_off_flow). In the baseline run the 60 s fallback was
             never used (alerts_near = 0 everywhere). A TCP/UDP alert without ports (an MMT rule that
             exposes no port attribute) can never hit strictly; it is counted in alerts_portless. ICMP: alerts carry no ICMP id, so an ICMP alert hits ICMP flows
             on the same host pair (either direction) whose window holds the alert time.
  pair       an alert hits every flow on the same unordered host pair, whatever the time and ports.
  P-flow recall = P flows hit / P flows (flows = both directions paired, flows.py).
"""
import argparse, csv, gzip, os, sys
from collections import Counter, defaultdict
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import flows as F

E = os.environ.get("ATT_EXP", os.path.expanduser("~/experiments/attack-us26"))
NEAR = 60.0
TYPES = ("P", "C", "L", "U")
# Derived rulesets: rescored from another ruleset's alerts with a sid filter (no replay).
#   et2-max-nodeleted: et2-max without the rules of emerging-deleted.rules. Several of those are
#   stubs with their content stripped (2009219, 2009954 match any "HTTP/1.x 200" response), so
#   they fire on every web session and inflate et2-max.
DERIVED = {"et2-max-nodeleted": ("et2-max", lambda sid, sm: sm.get(sid, ("", ""))[0] != "emerging-deleted")}

def sidmap(rs):
    path = {"et2-default": "et2", "et2-max": "et2", "et2-max-nodeleted": "et2", "et-suricata": "et"}.get(rs)
    m = {}
    if path and os.path.exists(f"{E}/{path}/sidfile.tsv"):
        for line in open(f"{E}/{path}/sidfile.tsv"):
            p = line.rstrip("\n").split("\t")
            if len(p) == 3:
                m[p[0]] = (p[1], p[2])
    return m

def iport(s):
    try:
        return int(float(s)) if s not in ("", None) else 0
    except ValueError:
        return 0

def score_capture(cap, rulesets):
    name = cap["name"]
    fl, st = F.load(os.path.expanduser(cap["flows_csv"]))
    strict, icmp, pairs = defaultdict(list), defaultdict(list), defaultdict(list)
    for f in fl:
        if f.proto in (1, 58):
            icmp[(f.a, f.b, f.proto)].append(f); icmp[(f.b, f.a, f.proto)].append(f)
        else:
            strict[(f.a, f.b, f.pa, f.pb, f.proto)].append(f)
            strict[(f.b, f.a, f.pb, f.pa, f.proto)].append(f)
        pairs[frozenset((f.a, f.b))].append(f)
    ntype = Counter(f.type if f.type in TYPES else "U" for f in fl)
    det_rows, score_rows = [], []
    for rs in rulesets:
        src_rs, keep = DERIVED.get(rs, (rs, None))
        sd = f"{E}/out/{src_rs}/{name}"
        od = f"{E}/out/{rs}/{name}"
        stf = f"{sd}/status"
        if not os.path.exists(stf):
            continue
        status = dict(kv.split("=", 1) for line in open(stf) for kv in line.strip().split("\t") if "=" in kv)
        if status.get("rc") != "0" or not os.path.exists(f"{sd}/alerts.tsv.gz"):
            # a failed replay (missing rules, engine error) must not read as "not detected"
            print(f"WARN {rs} {name}: rc={status.get('rc')} -- reported as ERROR, not scored", file=sys.stderr)
            det_rows.append([name, cap["technique"], cap["subtechnique"], rs, status.get("rc", "?"),
                             status.get("analyzed", "?"), "", "", "", "ERROR"] + [""] * (len(DET_H) - 11) + [st["label_rule"]])
            continue
        sm = sidmap(rs)
        if src_rs != rs:
            os.makedirs(od, exist_ok=True)
            with open(f"{od}/status", "w") as w:
                w.write(open(stf).read().rstrip("\n") + f"\nderived_from={src_rs}\tfilter=drop sids of emerging-deleted.rules\n")
        hit = {t: set() for t in TYPES}
        sid_n, sid_t, sid_P = Counter(), defaultdict(Counter), defaultdict(set)
        pair_alerted = set()
        tot = g1 = near = off = portless = 0
        with gzip.open(f"{sd}/alerts.tsv.gz", "rt") as fh:
            for line in fh:
                p = line.rstrip("\n").split("\t")
                if len(p) < 7:
                    continue
                ts, sid, proto, src, sport, dst, dport = p[:7]
                if keep and not keep(sid, sm):
                    continue
                tot += 1
                sid_n[sid] += 1
                if not sid.isdigit():
                    sid_t[sid]["gid"] += 1
                    continue
                g1 += 1
                try:
                    t = float(ts); pr = int(proto) if proto.isdigit() else -1
                except ValueError:
                    off += 1; sid_t[sid]["off"] += 1; continue
                pair_alerted.add(frozenset((src, dst)))
                if pr in (6, 17) and (sport == "" or dport == ""):
                    portless += 1     # e.g. MMT reports whose rule exposes no port attribute: pair only
                if pr in (1, 58):
                    cands = icmp.get((src, dst, pr), [])
                else:
                    cands = strict.get((src, dst, iport(sport), iport(dport), pr), [])
                inw = [f for f in cands if f.start - F.TOL <= t <= f.finish + F.TOL]
                if not inw and cands:
                    d, f = min(((max(f.start - t, t - f.finish), f) for f in cands), key=lambda x: x[0])
                    if d <= NEAR:
                        inw = [f]; near += 1
                if not inw:
                    off += 1; sid_t[sid]["off"] += 1; continue
                types = set()
                for f in inw:
                    ty = f.type if f.type in TYPES else "U"
                    hit[ty].add(f.fid); types.add(ty)
                    if ty == "P":
                        sid_P[sid].add(f.fid)
                sid_t[sid]["P" if "P" in types else sorted(types)[0]] += 1
        phit = {t: set() for t in TYPES}
        for pk in pair_alerted:
            for f in pairs.get(pk, ()):
                phit[f.type if f.type in TYPES else "U"].add(f.fid)
        nP = ntype["P"]
        rec = lambda h: f"{len(h) / nP:.6f}" if nP else ""
        on_P = sum(sid_t[s]["P"] for s in sid_t); on_nonP = sum(sid_t[s][t] for s in sid_t for t in ("C", "L", "U"))
        det_rows.append([name, cap["technique"], cap["subtechnique"], rs, status.get("rc", "?"), status.get("analyzed", "?"),
                         tot, g1, sum(1 for s in sid_n if s.isdigit()), int(g1 > 0), nP, len(hit["P"]), len(phit["P"]),
                         rec(hit["P"]), rec(phit["P"]), sum(ntype[t] for t in ("C", "L", "U")),
                         sum(len(hit[t]) for t in ("C", "L", "U")), on_P, on_nonP, off, near, portless, st["label_rule"]])
        for attr, h in (("strict", hit), ("pair", phit)):
            score_rows.append([name, rs, attr, nP, len(h["P"]), rec(h["P"])] +
                              [x for t in ("C", "L", "U") for x in (ntype[t], len(h[t]))])
        key = lambda s: (0, int(s)) if s.isdigit() else (1, s)
        with open(f"{od}/counts.tsv", "w") as w:
            w.write("sid\talerts\ton_P\ton_C\ton_L\ton_U\toff_flow\tP_flows_strict\tet_file\tet_default_enabled\n")
            for s in sorted(sid_n, key=key):
                c = sid_t[s]; fe = sm.get(s, ("", ""))
                w.write("\t".join(map(str, [s, sid_n[s], c["P"], c["C"], c["L"], c["U"], c["off"] + c["gid"],
                                             len(sid_P[s]), fe[0], fe[1]])) + "\n")
    return det_rows, score_rows

DET_H = ["capture", "technique", "subtechnique", "ruleset", "rc", "packets_analyzed", "alerts_total", "alerts_gid1",
         "sids_gid1", "detected", "P_flows", "P_hit_strict", "P_hit_pair", "P_recall_strict", "P_recall_pair",
         "nonP_flows", "nonP_hit_strict", "alerts_on_P", "alerts_on_nonP", "alerts_off_flow", "alerts_near",
         "alerts_portless", "label_rule"]
SC_H = ["capture", "ruleset", "attribution", "P_flows", "P_hit", "P_recall", "C_flows", "C_hit", "L_flows", "L_hit",
        "U_flows", "U_hit"]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    ap.add_argument("--rulesets", default="et2-default,et2-max,et2-max-nodeleted,et-suricata,snort,suricata,mmt")
    a = ap.parse_args()
    caps = list(csv.DictReader(open(f"{E}/captures.tsv"), delimiter="\t"))
    os.makedirs(f"{E}/score-parts", exist_ok=True)
    for cap in caps:
        if a.only and cap["name"] != a.only:
            continue
        d, s = score_capture(cap, a.rulesets.split(","))
        for fn, h, rows in (("detection", DET_H, d), ("scores", SC_H, s)):
            with open(f"{E}/score-parts/{cap['name']}.{fn}.csv", "w", newline="") as w:
                cw = csv.writer(w); cw.writerow(h); cw.writerows(rows)
        print(f"scored {cap['name']}: {len(d)} rulesets", file=sys.stderr)

main()
