#!/usr/bin/env python3
"""Flow-level scoring of one replay against both Thursday label sets (issue #90).

Usage: score.py <ruleset> [--name thursday]
Reads  $CIC_EXP/labels/{orig,cns}.tsv.gz (labels.py build) and $CIC_EXP/out/<ruleset>/<name>/alerts.tsv.gz
Writes $CIC_EXP/score-parts/<ruleset>.{scores,per_attack,noisy}.csv and
       $CIC_EXP/out/<ruleset>/<name>/counts.tsv (per-sid aggregates: alerts and flows hit per label set)

Label sets (labelset column)
  orig                  CIC GeneratedLabelledFlows, Thursday morning + afternoon CSVs (458,968 rows =
                        Asad et al. Table 2). Malicious = any label other than BENIGN.
  cns                   CNS2022 thursday.csv, "Attempted" flows (Attempted Category != -1) counted as
                        benign (the authors' recommendation). Primary corrected-label result.
  cns-attempted-attack  CNS2022 with the attempted flows counted as malicious (sensitivity check).
  cns-excl-portscan     CNS2022 primary truth with the 71,767 "Infiltration - Portscan" flows left out of
                        both counts, so web and infiltration results are not swamped by the scan.
Each CSV row is one flow; duplicate rows are kept (Asad's unit).

Attributions (only gid-1 alerts; Snort preprocessor/decoder events "gid:sid" are counted, never scored)
  strict  the alert's 5-tuple equals the flow's in either direction (ICMP/other: ports 0) and the alert
          time lies in the flow window +-TOL (1 s). Flow windows: cns [start, start+duration];
          orig [minute, minute+60 s+duration] because CIC timestamps carry no seconds. Every flow whose
          window holds the alert is hit (5-tuples repeat). A TCP/UDP alert without ports (MMT rules
          that expose none) cannot hit strictly (alerts_portless).
  pair    the alert hits every flow on the same unordered host pair whose window overlaps
          [t-PAIR_WIN, t+PAIR_WIN] (PAIR_WIN = 60 s), whatever the ports.
  pair-anytime  the alert hits every flow on the same unordered host pair, whatever the time and ports
          (the TII-SSRC-23 / US26 "pair"). Asad et al. do not state their alert-to-flow mapping; this
          loosest reading is reported to bracket it. MMT reports incidents (one
          alert per rule window) while Snort/Suricata report packets, so strict under-counts MMT.
TPR = TP / malicious flows, TNR = TN / benign flows (flow hit = predicted malicious).
"""
import argparse, bisect, csv, gzip, os, sys
from collections import Counter, defaultdict

E = os.environ.get("CIC_EXP", os.path.expanduser("~/experiments/cic-ids2017"))
B = os.environ.get("CIC_BUNDLE", os.path.join(E, "repo/examples/2026-12-03-cic-ids2017"))
TOL = 1.0
PAIR_WIN = float(os.environ.get("PAIR_WIN", "60"))
LABELSETS = ("orig", "cns")
TOP = 15
PCAP_PACKETS = os.environ.get("CIC_PCAP_PACKETS", "9322025")    # capinfos; every engine must read all
ATTS = ("strict", "pair", "pair-anytime")

class LS:
    def __init__(self, name):
        self.name = name
        self.t0, self.t1, self.cls, self.att = [], [], [], []
        self.strict = defaultdict(list)
        pairs = defaultdict(list)
        with gzip.open(os.path.join(E, "labels", f"{name}.tsv.gz"), "rt") as fh:
            for i, line in enumerate(fh):
                src, sp, dst, dp, pr, t0, t1, lab, cls, att = line.rstrip("\n").split("\t")
                t0 = float(t0); t1 = float(t1)
                self.t0.append(t0); self.t1.append(t1); self.cls.append(cls); self.att.append(att not in ("-1", ""))
                sp, dp, pr = int(sp), int(dp), int(pr)
                if pr not in (6, 17):
                    sp = dp = 0
                self.strict[(src, dst, sp, dp, pr)].append(i)
                if (dst, src, dp, sp, pr) != (src, dst, sp, dp, pr):
                    self.strict[(dst, src, dp, sp, pr)].append(i)
                pairs[(src, dst) if src <= dst else (dst, src)].append(i)
        self.n = len(self.t0)
        self.pairs = {}
        for k, ids in pairs.items():
            ids.sort(key=lambda i: self.t0[i])
            span = max(self.t1[i] - self.t0[i] for i in ids)
            self.pairs[k] = ([self.t0[i] for i in ids], ids, span)

    def strict_hits(self, src, dst, sp, dp, pr, t):
        if pr not in (6, 17):
            sp = dp = 0
        return [i for i in self.strict.get((src, dst, sp, dp, pr), ()) if self.t0[i] - TOL <= t <= self.t1[i] + TOL]

    def pair_hits(self, src, dst, t):
        v = self.pairs.get((src, dst) if src <= dst else (dst, src))
        if not v:
            return []
        t0s, ids, span = v
        lo = bisect.bisect_left(t0s, t - PAIR_WIN - span - TOL)
        hi = bisect.bisect_right(t0s, t + PAIR_WIN + TOL)
        return [ids[j] for j in range(lo, hi) if self.t1[ids[j]] + PAIR_WIN + TOL >= t]

def truth(ls, variant):
    """malicious flag per flow for a label-set variant (None = flow left out)"""
    if variant == "cns":
        return [c != "benign" and not a for c, a in zip(ls.cls, ls.att)]
    if variant == "cns-excl-portscan":
        return [None if c == "infil-portscan" else (c != "benign" and not a) for c, a in zip(ls.cls, ls.att)]
    return [c != "benign" for c in ls.cls]

def iport(s):
    try:
        return int(float(s)) if s not in ("", None) else 0
    except ValueError:
        return 0

def sidmsgs(rs, od):
    m = {}
    if rs.startswith("mmt"):     # MMT: property id -> description from the bundle's XML rules
        import glob, re
        for x in glob.glob(os.path.join(B, "mmt-rules", "*.xml")):
            for pid, desc in re.findall(r'<property[^>]*?property_id\s*=\s*"(\d+)"[^>]*?description\s*=\s*"([^"]*)"', open(x, errors="replace").read(), re.S):
                m.setdefault(pid, " ".join(desc.split()))
    p = os.path.join(E, "rs", rs, "sidmsg.tsv")
    if os.path.exists(p):
        for line in open(p, errors="replace"):
            x = line.rstrip("\n").split("\t")
            if len(x) >= 2:
                m.setdefault(x[0], x[1])
    mp = os.path.join(od, "msgs.tsv")
    if os.path.exists(mp):
        for line in open(mp, errors="replace"):
            x = line.rstrip("\n").split("\t")
            if len(x) >= 2 and x[1]:
                m[x[0]] = x[1]
    return m

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ruleset"); ap.add_argument("--name", default="thursday")
    a = ap.parse_args()
    rs = a.ruleset
    od = os.path.join(E, "out", rs, a.name)
    os.makedirs(os.path.join(E, "score-parts"), exist_ok=True)
    st = {}
    if os.path.exists(f"{od}/status"):
        st = dict(kv.split("=", 1) for line in open(f"{od}/status") for kv in line.strip().split("\t") if "=" in kv)
    variants = [("orig", "orig"), ("cns", "cns"), ("cns-attempted-attack", "cns"), ("cns-excl-portscan", "cns")]
    SC_H = ["ruleset", "labelset", "attribution", "malicious_flows", "benign_flows", "TP", "FN", "TN", "FP", "TPR", "TNR",
            "balanced_acc", "alerts_total", "alerts_gid1", "alerts_on_flow_strict", "alerts_off_flow_strict", "alerts_portless",
            "rc", "packets", "packets_ok", "seconds"]
    if st.get("rc") != "0" or not os.path.exists(f"{od}/alerts.tsv.gz"):
        print(f"WARN {rs}: rc={st.get('rc')} -- ERROR row, not scored", file=sys.stderr)
        with open(os.path.join(E, "score-parts", f"{rs}.scores.csv"), "w", newline="") as w:
            cw = csv.writer(w); cw.writerow(SC_H)
            for v, _ in variants:
                for att in ATTS:
                    cw.writerow([rs, v, att] + [""] * 14 + [st.get("rc", "missing"), "", "", ""])
        for k in ("per_attack", "noisy"):
            open(os.path.join(E, "score-parts", f"{rs}.{k}.csv"), "w").close()
        return
    L = {n: LS(n) for n in LABELSETS}
    hit = {(n, att): set() for n in LABELSETS for att in ATTS}
    pair_any = set()                    # unordered host pairs with at least one gid-1 alert
    sid_hit = defaultdict(set)          # (sid, labelset, attribution) -> flow ids
    sid_n, sid_off = Counter(), Counter()
    seen_pair = set()                   # (sid, pair, second) already expanded
    tot = g1 = portless = 0
    on_flow = Counter(); off_flow = Counter()
    with gzip.open(f"{od}/alerts.tsv.gz", "rt") as fh:
        for line in fh:
            p = line.rstrip("\n").split("\t")
            if len(p) < 7:
                continue
            ts, sid, proto, src, sport, dst, dport = p[:7]
            tot += 1; sid_n[sid] += 1
            if not sid.isdigit():
                continue
            g1 += 1
            try:
                t = float(ts); pr = int(proto) if proto.lstrip("-").isdigit() else -1
            except ValueError:
                continue
            nop = pr in (6, 17) and (sport == "" or dport == "")
            portless += nop
            for n, ls in L.items():
                if not nop:
                    h = ls.strict_hits(src, dst, iport(sport), iport(dport), pr, t)
                    if h:
                        on_flow[n] += 1; hit[(n, "strict")].update(h); sid_hit[(sid, n, "strict")].update(h)
                    else:
                        off_flow[n] += 1; sid_off[(sid, n)] += 1
                else:
                    off_flow[n] += 1; sid_off[(sid, n)] += 1
                if (sid, n, src, dst) not in pair_any:
                    pair_any.add((sid, n, src, dst))
                k = (sid, n, src, dst, int(t))
                if k in seen_pair:
                    continue
                seen_pair.add(k)
                h = ls.pair_hits(src, dst, t)
                if h:
                    hit[(n, "pair")].update(h); sid_hit[(sid, n, "pair")].update(h)
    for (sid, n, src, dst) in pair_any:
        v = L[n].pairs.get((src, dst) if src <= dst else (dst, src))
        if v:
            hit[(n, "pair-anytime")].update(v[1]); sid_hit[(sid, n, "pair-anytime")].update(v[1])
    msgs = sidmsgs(rs, od)
    pk_ok = int(str(st.get("analyzed")) == PCAP_PACKETS)
    if st.get("count_unit") == "messages":
        pk_ok = "n/a (MMT counts messages)"
    elif not pk_ok:
        print(f"WARN {rs}: packets analyzed {st.get('analyzed')} != {PCAP_PACKETS}", file=sys.stderr)
    sc_rows, pa_rows, nz_rows = [], [], []
    for v, n in variants:
        ls = L[n]; mal = truth(ls, v)
        nm = sum(1 for x in mal if x); nb = sum(1 for x in mal if x is False)
        for att in ATTS:
            h = hit[(n, att)]
            tp = sum(1 for i in h if mal[i]); fp = sum(1 for i in h if mal[i] is False)
            tpr = tp / nm if nm else 0; tnr = (nb - fp) / nb if nb else 0
            sc_rows.append([rs, v, att, nm, nb, tp, nm - tp, nb - fp, fp, f"{tpr:.6f}", f"{tnr:.6f}", f"{(tpr + tnr) / 2:.6f}",
                            tot, g1, on_flow[n], off_flow[n], portless, st.get("rc"), st.get("analyzed"), pk_ok, st.get("seconds")])
            if v in ("orig", "cns"):
                cn = Counter(ls.cls); ch = Counter(ls.cls[i] for i in h)
                if n == "cns":     # step 3 as CIC describes it: Dropbox download + the portscan from the Vista
                    s3 = ("infil-dropbox-portscan", "infil-portscan")
                    cn["infil-step3-dropbox+portscan"] = sum(cn[c] for c in s3); ch["infil-step3-dropbox+portscan"] = sum(ch[c] for c in s3)
                for c in sorted(cn):
                    pa_rows.append([rs, n, att, c, cn[c], ch[c], f"{ch[c] / cn[c]:.6f}"])
                # noisiest sids: most benign flows hit (this variant's truth)
                per = []
                for (sid, nn, aa), fl in sid_hit.items():
                    if nn != n or aa != att:
                        continue
                    b = sum(1 for i in fl if mal[i] is False)
                    per.append((b, sum(1 for i in fl if mal[i]), sid))
                per.sort(key=lambda x: (-x[0], -x[1]))
                for r, (b, m, sid) in enumerate(per[:TOP], 1):
                    nz_rows.append([rs, v, att, r, sid, msgs.get(sid, ""), sid_n[sid], b, m, f"{b / nb:.6f}" if nb else ""])
    with open(f"{od}/counts.tsv", "w") as w:
        cols = [f"{n}_{k}_{att}" for n in LABELSETS for att in ATTS for k in ("mal", "ben")]
        w.write("sid\talerts\t" + "\t".join(cols) + "\t" + "\t".join(f"{n}_off_flow_strict" for n in LABELSETS) + "\tmsg\n")
        key = lambda s: (0, int(s)) if s.isdigit() else (1, s)
        truths = {n: truth(L[n], n) for n in LABELSETS}
        for sid in sorted(sid_n, key=key):
            vals = []
            for n in LABELSETS:
                for att in ATTS:
                    fl = sid_hit.get((sid, n, att), ())
                    m = sum(1 for i in fl if truths[n][i]); vals += [m, len(fl) - m]
            w.write("\t".join(map(str, [sid, sid_n[sid]] + vals + [sid_off[(sid, n)] for n in LABELSETS])) + "\t" + msgs.get(sid, "") + "\n")
    for k, h, rows in (("scores", SC_H, sc_rows),
                       ("per_attack", ["ruleset", "labelset", "attribution", "class", "flows", "hit", "recall"], pa_rows),
                       ("noisy", ["ruleset", "labelset", "attribution", "rank", "sid", "msg", "alerts", "benign_flows_hit",
                                  "malicious_flows_hit", "benign_share"], nz_rows)):
        with open(os.path.join(E, "score-parts", f"{rs}.{k}.csv"), "w", newline="") as w:
            cw = csv.writer(w); cw.writerow(h); cw.writerows(rows)
    for r in sc_rows:
        print(*r[:12], sep="\t")

main()
