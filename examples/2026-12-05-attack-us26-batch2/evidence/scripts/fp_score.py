#!/usr/bin/env python3
"""Score the benign (false-positive) replay of fp_run.sh, then combine it with the attack side.

Usage: fp_score.py [--rulesets a,b,...] [--detection $ATT_EXP/detection.csv] [--out DIR]
Reads  $FP_EXP/out/<ruleset>/<capture>/{status,alerts.tsv.gz} (fp_run.sh -> run_one.sh -> alerts.py),
       the per-capture packet tables of prepare_fp.sh ($FP_WORK/<capture>.pcap.tsv.gz,
       "proto|src|dst|sport|dport<TAB>epoch", ICMP keyed on type|id),
       evidence/fp-subset/SHA256SUMS.{archive,repaired} (the 28 pcapfix-repaired captures),
       and the attack side's detection.csv (score.py) for TP.
Writes (committable, no addresses or capture names):
       DIR/summary.csv   one row per ruleset: benign alerts, sids, FP flows, FPR, FTTAR, GM
       DIR/per_sid.csv   one row per (ruleset, sid) that fired on benign traffic
       and, on the replay host only, $FP_EXP/per_capture.tsv (capture names hold host addresses).

Definitions (Munoz-Calle et al. 2027, Table 5; every alert on the benign subset is a false positive)
  raw FP alerts   rule alerts (gid 1) on the 204 benign captures. Snort preprocessor/decoder events
                  (gid != 1) are counted apart (alerts_other_gid), as on the attack side.
  FP flow         a benign one-way flow, key (proto, src, dst, sport, dport), ICMP (proto, src, dst,
                  type, id): the key of prepare_fp.sh, whose count is the FPR denominator 4,259,831.
                  Each alert marks the key of the packet it was raised on:
                  - TCP/UDP alert with both ports: its own 5-tuple (IPv6 addresses normalised);
                  - ICMP alert, or an alert without ports (MMT rules that expose no port attribute,
                    IP-level alerts): the packet of the same capture with the same src and dst whose
                    time is nearest the alert time, within 1 ms (same protocol when the alert has
                    one). Its key is taken from the packet table.
                  An alert whose key is not in its capture's packet table, or which finds no packet
                  within 1 ms, is "unmapped": it stays a raw FP alert, is not flow-correlated, and
                  counts as one FP flow per distinct (proto, src, dst, sport, dport) it carries.
  FP alerts (flow-correlated) = gid-1 alerts mapped to a benign flow key.
  FPR             FP flows / benign flows. The denominators are recounted here from the packet tables
                  (distinct keys per capture, summed: no key spans two captures) and must equal the
                  fp-subset README's 4,259,831 one-way / 2,230,228 direction-normalised (fpr_bi).
  excl_repaired   the same without the 28 pcapfix-repaired DESKTOP captures (numerator and
                  denominator), because pcapfix may have altered payload bytes there. per_sid.csv
                  compares those 28 with the 10 clean DESKTOP captures of the same host image.
  TP (attack)     from detection.csv: tp_alerts_flow = alerts_on_P (gid-1 alerts strictly attributed
                  to a Type-P flow), tp_alerts_raw = alerts_gid1, over the 6 pilot captures;
                  TPR = captures detected / 6 (the paper's per-incident unit).
  FTTAR_flow = FP flow-correlated alerts / tp_alerts_flow;  FTTAR_raw = raw FP alerts / tp_alerts_raw.
  GM = sqrt(TPR * (1 - FPR)).
  Paper scale: the subset holds 1/18.47 of the paper's 78,694,206 benign flows, so
  fp_flows_at_paper_scale = FPR * 78,694,206 and fttar_raw_at_paper_scale = raw FP alerts * 18.47 /
  tp_alerts_raw (a linear extrapolation; TP still covers 6 techniques, not 110).
"""
import argparse, bisect, csv, glob, gzip, ipaddress, math, os, re, sys
from collections import Counter, defaultdict

ATT_EXP = os.environ.get("ATT_EXP", os.path.expanduser("~/experiments/attack-us26"))
FP_EXP = os.environ.get("FP_EXP", f"{ATT_EXP}/fp")
FP_WORK = os.environ.get("FP_WORK", os.path.expanduser("~/datasets/cic-ids2018-benign/wed-14-02/work"))
HERE = os.path.dirname(os.path.abspath(__file__))
BUNDLE = os.environ.get("ATT_BUNDLE") or os.path.dirname(os.path.dirname(HERE))   # b2: batch-2 bundle from env
FP_SUBSET = os.environ.get("FP_SUBSET_DIR", f"{BUNDLE}/evidence/fp-subset")   # b2: manifests of the pilot bundle
UNI, BI, PAPER = 4259831, 2230228, 78694206
TOL = 0.001
ENGINE = {"snort": "Snort 3.7.3.0", "suricata": "Suricata 7.0.17", "mmt": "MMT-Security 1.2.20",
          "et2-default": "Snort 2.9.20", "et2-max": "Snort 2.9.20", "et2-max-nodeleted": "Snort 2.9.20 (derived)",
          "et-suricata": "Suricata 7.0.17"}
OURS = ("snort", "suricata", "mmt")

_ip = {}
def nip(a):
    if ":" not in a:
        return a
    if a not in _ip:
        try: _ip[a] = str(ipaddress.ip_address(a))
        except ValueError: _ip[a] = a
    return _ip[a]

def bi(key):
    p, s, d, sp, dp = key.split("|")
    return "|".join((p, d, s, dp, sp)) if (s, sp) > (d, dp) else key

def sidmaps():
    """sid -> (et file, enabled-by-default) for the ET rulesets, and sid -> msg for every ruleset."""
    ef, msg = {}, defaultdict(dict)
    if os.path.exists(f"{ATT_EXP}/et2/sidfile.tsv"):
        for line in open(f"{ATT_EXP}/et2/sidfile.tsv"):
            p = line.rstrip("\n").split("\t")
            if len(p) == 3: ef[p[0]] = (p[1], p[2])
    rx = re.compile(r'msg\s*:\s*"((?:[^"\\]|\\.)*)".*?\bsid\s*:\s*(\d+)')
    srcs = {"snort": [f"{BUNDLE}/evidence/replay/snort.rules"], "suricata": [f"{BUNDLE}/evidence/replay/suricata.rules"],
            "et2": [f"{ATT_EXP}/et2/conf/et2-max.rules"], "et-suricata": [f"{ATT_EXP}/et/enabled.rules"]}
    for k, files in srcs.items():
        for fn in files:
            if not os.path.exists(fn): continue
            for line in open(fn, errors="replace"):
                m = rx.search(line)
                if m: msg[k][m.group(2)] = m.group(1)
    for fn in glob.glob(f"{BUNDLE}/mmt-rules/*.xml"):
        t = open(fn, errors="replace").read()
        for m in re.finditer(r'<property[^>]*property_id\s*=\s*"(\d+)"[^>]*description\s*=\s*"([^"]*)"', t, re.S):
            msg["mmt"][m.group(1)] = m.group(2)
    return ef, msg

def repaired_set():
    d = FP_SUBSET
    rd = lambda f: {l.split()[1]: l.split()[0] for l in open(f"{d}/{f}") if l.strip()}
    a, r = rd("SHA256SUMS.archive"), rd("SHA256SUMS.repaired")
    return {n[:-5] for n in r if a.get(n) != r[n]}

_priv = {}
def private(a):
    if a not in _priv:
        try: _priv[a] = ipaddress.ip_address(a).is_private
        except ValueError: _priv[a] = False
    return _priv[a]

def mmt_log(path):
    """packets (messages received) and reports dropped as too big (tcp.p_payload > max_message_size)."""
    n = drop = 0
    try:
        for line in open(path, errors="replace"):
            if "too big" in line: drop += 1
            elif "messages received" in line: n = int(line.split()[0])
    except (OSError, ValueError):
        pass
    return n, drop

def status(path):
    try:
        return dict(kv.split("=", 1) for line in open(path) for kv in line.strip().split("\t") if "=" in kv)
    except OSError:
        return {}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rulesets", default="snort,suricata,mmt,et2-default,et2-max,et2-max-nodeleted,et-suricata")
    ap.add_argument("--detection", default=f"{ATT_EXP}/detection.csv")
    ap.add_argument("--out", default=f"{BUNDLE}/evidence/fp")
    a = ap.parse_args()
    rsets = a.rulesets.split(",")
    src = {rs: ("et2-max" if rs == "et2-max-nodeleted" else rs) for rs in rsets}
    ef, msgs = sidmaps()
    keep = {rs: (lambda s: True) for rs in rsets}
    if "et2-max-nodeleted" in rsets:
        keep["et2-max-nodeleted"] = lambda s: ef.get(s, ("", ""))[0] != "emerging-deleted"
    rep = repaired_set()
    flows_clean = {rs: set() for rs in rsets}
    caps = sorted(os.path.basename(p)[:-5] for p in glob.glob(os.path.expanduser(
        os.environ.get("FP_PCAPS", "~/datasets/cic-ids2018-benign/wed-14-02/pcap")) + "/*.pcap"))
    if len(rep) != 28: print(f"WARN repaired set has {len(rep)} captures, expected 28", file=sys.stderr)

    S = {rs: Counter() for rs in rsets}                 # per-ruleset scalars
    flows_u = {rs: set() for rs in rsets}               # global FP keys (hashes), one-way
    flows_b = {rs: set() for rs in rsets}               # direction-normalised
    flows_rep = {rs: set() for rs in rsets}
    den = Counter()                                     # recounted denominators
    desk = lambda c: c.startswith("capDESKTOP")
    sid_cd = {rs: Counter() for rs in rsets}            # alerts on the 10 clean DESKTOP captures
    sid_rc = {rs: Counter() for rs in rsets}            # repaired captures with >= 1 alert of the sid
    sid_cc = {rs: Counter() for rs in rsets}            # clean DESKTOP captures with >= 1 alert
    sid_pp = {rs: Counter() for rs in rsets}            # alerts with both addresses private (RFC 1918 etc.)
    sid_n = {rs: Counter() for rs in rsets}
    sid_f = {rs: defaultdict(set) for rs in rsets}
    sid_caps = {rs: Counter() for rs in rsets}
    sid_rep = {rs: Counter() for rs in rsets}
    per_cap = []
    for ci, cap in enumerate(caps):
        # 1. read the alerts of every ruleset on this capture
        alerts = {}
        for r in set(src.values()):
            st = status(f"{FP_EXP}/out/{r}/{cap}/status")
            ag = f"{FP_EXP}/out/{r}/{cap}/alerts.tsv.gz"
            if st.get("rc") != "0" or not os.path.exists(ag):
                alerts[r] = None; continue
            rows = []
            with gzip.open(ag, "rt") as fh:
                for line in fh:
                    p = line.rstrip("\n").split("\t")
                    if len(p) >= 7: rows.append(p[:7])
            alerts[r] = (rows, st)
        # 2. what needs the packet table: direct keys to confirm, and (src,dst) time lookups
        direct, look = set(), defaultdict(list)
        for r, v in alerts.items():
            if not v: continue
            for ts, sid, pr, s, sp, d, dp in v[0]:
                if not sid.isdigit(): continue
                s, d = nip(s), nip(d)
                if pr in ("6", "17") and sp != "" and dp != "":
                    direct.add(f"{pr}|{s}|{d}|{int(float(sp))}|{int(float(dp))}")
                else:
                    try: look[(s, d)].append(float(ts))
                    except ValueError: pass
        found, near = set(), {}
        if True:                                        # always: the denominators are recounted too
            lk = {k: sorted(v) for k, v in look.items()}
            best = {}
            pt = f"{FP_WORK}/{cap}.pcap.tsv.gz"
            with gzip.open(pt, "rt") as fh:
                ku, kb = set(), set()
                for line in fh:
                    key, _, t = line.rstrip("\n").partition("\t")
                    ku.add(key)
                    if key in direct:
                        found.add(key)
                    if lk:
                        p = key.split("|", 3)
                        ts_ = lk.get((p[1], p[2]))
                        if ts_:
                            t = float(t); i = bisect.bisect_left(ts_, t - TOL)
                            while i < len(ts_) and ts_[i] <= t + TOL:
                                k2 = (p[1], p[2], ts_[i]); dd = abs(ts_[i] - t)
                                best.setdefault(k2, []).append((dd, p[0], key))
                                i += 1
            for k2, c in best.items():
                near[k2] = sorted(c)
            nb = len({bi(k) for k in ku})
            den["uni"] += len(ku); den["bi"] += nb
            if cap not in rep: den["uni_clean"] += len(ku); den["bi_clean"] += nb
            del ku
        # 3. score each ruleset
        for rs in rsets:
            v = alerts.get(src[rs])
            r = S[rs]
            if v is None:
                r["pcaps_failed"] += 1; continue
            rows, st = v
            r["pcaps_ok"] += 1
            try: r["packets_analyzed"] += int(st.get("analyzed", "0"))
            except ValueError:
                if src[rs] == "mmt":
                    n, drop = mmt_log(f"{FP_EXP}/out/mmt/{cap}/run.log")
                    r["packets_analyzed"] += n; r["mmt_reports_dropped"] += drop
                    if drop: r["mmt_captures_with_drops"] += 1
            isrep = cap in rep
            ncap = Counter()
            seen = set()
            for ts, sid, pr, s, sp, d, dp in rows:
                if not keep[rs](sid): continue
                ncap["all"] += 1
                if not sid.isdigit():
                    r["alerts_other_gid"] += 1
                    if isrep: r["repaired_alerts_other_gid"] += 1
                    sid_n[rs][sid] += 1; seen.add(sid)
                    if isrep: sid_rep[rs][sid] += 1
                    continue
                r["alerts_gid1"] += 1; ncap["gid1"] += 1
                s, d = nip(s), nip(d)
                key = None
                if pr in ("6", "17") and sp != "" and dp != "":
                    k = f"{pr}|{s}|{d}|{int(float(sp))}|{int(float(dp))}"
                    if k in found: key = k; r["mapped_direct"] += 1
                    else: r["unmapped"] += 1; key = "x" + k
                else:
                    try: c = near.get((s, d, float(ts)), [])
                    except ValueError: c = []
                    if pr in ("1", "58", "6", "17"): c = [x for x in c if x[1] == pr]
                    if c: key = c[0][2]; r["mapped_by_time"] += 1
                    else: r["unmapped"] += 1; key = f"x{pr}|{s}|{d}|{sp}|{dp}"
                if not key.startswith("x"): r["fp_alerts_flow"] += 1
                h = hash(key); flows_u[rs].add(h)
                flows_b[rs].add(hash(bi(key.lstrip("x")) + ("x" if key.startswith("x") else "")))
                if isrep:
                    r["repaired_alerts_gid1"] += 1; flows_rep[rs].add(h)
                else:
                    r["clean_alerts_gid1"] += 1; flows_clean[rs].add(h)
                    if desk(cap): sid_cd[rs][sid] += 1
                if private(s) and private(d): sid_pp[rs][sid] += 1
                sid_n[rs][sid] += 1; sid_f[rs][sid].add(h); seen.add(sid)
                if isrep: sid_rep[rs][sid] += 1
            for sid in seen:
                sid_caps[rs][sid] += 1
                if isrep: sid_rc[rs][sid] += 1
                elif desk(cap): sid_cc[rs][sid] += 1
            if ncap["gid1"]: r["pcaps_with_alerts"] += 1
            per_cap.append((rs, cap, int(isrep), ncap["all"], ncap["gid1"]))
        if ci % 20 == 0: print(f"{ci + 1}/{len(caps)} {cap}", file=sys.stderr)

    # attack side (TP)
    tp = defaultdict(Counter)
    if os.path.exists(a.detection):
        for row in csv.DictReader(open(a.detection)):
            t = tp[row["ruleset"]]
            if row["detected"] in ("0", "1"):
                t["caps"] += 1; t["detected"] += int(row["detected"])
                t["flow"] += int(row["alerts_on_P"] or 0); t["raw"] += int(row["alerts_gid1"] or 0)
            else:
                t["errors"] += 1
    os.makedirs(a.out, exist_ok=True)
    H = ["ruleset", "engine", "pcaps_ok", "pcaps_failed", "packets_analyzed", "fp_alerts_raw", "fp_alerts_flow",
         "fp_alerts_unmapped", "fp_alerts_mapped_by_time", "alerts_other_gid", "sids_gid1", "pcaps_with_alerts",
         "fp_flows", "fpr", "fp_flows_bi", "fpr_bi", "repaired_alerts_gid1", "repaired_alerts_other_gid",
         "repaired_fp_flows", "fp_alerts_raw_excl_repaired", "fp_flows_excl_repaired", "fpr_excl_repaired",
         "mmt_reports_dropped", "tp_captures", "tp_detected", "tpr", "tp_alerts_flow", "tp_alerts_raw",
         "fttar_flow", "fttar_raw", "gm", "fp_flows_at_paper_scale", "fttar_raw_at_paper_scale"]
    f6 = lambda x: "" if x is None else f"{x:.6g}"
    rows = []
    for rs in rsets:
        r = S[rs]; t = tp.get(rs, Counter())
        fpr = len(flows_u[rs]) / den["uni"]; fprb = len(flows_b[rs]) / den["bi"]
        fprc = len(flows_clean[rs]) / den["uni_clean"]
        ok = t["caps"] == 6 and not t["errors"]
        tpr = t["detected"] / 6 if ok else None
        div = lambda n, dn: (n / dn if dn else (math.inf if n else None)) if ok else None
        fttar_f, fttar_r = div(r["fp_alerts_flow"], t["flow"]), div(r["alerts_gid1"], t["raw"])
        fttar_p = div(r["alerts_gid1"] * PAPER / UNI, t["raw"])
        rows.append([rs, ENGINE.get(rs, ""), r["pcaps_ok"], r["pcaps_failed"], r["packets_analyzed"],
                     r["alerts_gid1"], r["fp_alerts_flow"], r["unmapped"], r["mapped_by_time"], r["alerts_other_gid"],
                     sum(1 for s in sid_n[rs] if s.isdigit()), r["pcaps_with_alerts"],
                     len(flows_u[rs]), f"{fpr:.8f}", len(flows_b[rs]), f"{fprb:.8f}",
                     r["repaired_alerts_gid1"], r["repaired_alerts_other_gid"], len(flows_rep[rs]),
                     r["clean_alerts_gid1"], len(flows_clean[rs]), f"{fprc:.8f}",
                     r["mmt_reports_dropped"] if src[rs] == "mmt" else "",
                     t["caps"] if ok else "", t["detected"] if ok else "", f6(tpr), t["flow"] if ok else "",
                     t["raw"] if ok else "", f6(fttar_f), f6(fttar_r),
                     f6(math.sqrt(tpr * (1 - fpr)) if ok else None), round(fpr * PAPER), f6(fttar_p)])
    with open(f"{a.out}/summary.csv", "w", newline="") as w:
        cw = csv.writer(w); cw.writerow(H); cw.writerows(rows)
    with open(f"{a.out}/per_sid.csv", "w", newline="") as w:
        cw = csv.writer(w)
        cw.writerow(["ruleset", "sid", "fp_alerts", "fp_flows", "captures", "alerts_on_repaired",
                     "repaired_captures_of_28", "alerts_on_clean_desktop", "clean_desktop_captures_of_10",
                     "alerts_both_private", "et_file", "et_default_enabled", "msg"])
        for rs in rsets:
            mk = {"et2-default": "et2", "et2-max": "et2", "et2-max-nodeleted": "et2"}.get(rs, rs)
            for sid, n in sorted(sid_n[rs].items(), key=lambda x: (-x[1], x[0])):
                fe = ef.get(sid, ("", "")) if rs.startswith("et2") else ("", "")
                cw.writerow([rs, sid, n, len(sid_f[rs][sid]), sid_caps[rs][sid], sid_rep[rs][sid], sid_rc[rs][sid],
                             sid_cd[rs][sid], sid_cc[rs][sid], sid_pp[rs][sid], fe[0], fe[1],
                             msgs.get(mk, {}).get(sid, "")])
    with open(f"{FP_EXP}/per_capture.tsv", "w") as w:
        w.write("ruleset\tcapture\trepaired\talerts_all\talerts_gid1\n")
        for x in per_cap: w.write("\t".join(map(str, x)) + "\n")
    with open(f"{a.out}/denominators.csv", "w") as w:
        w.write("flows,all_204,excl_28_repaired,readme_all_204\n")
        w.write(f"one_way,{den['uni']},{den['uni_clean']},{UNI}\nbidirectional,{den['bi']},{den['bi_clean']},{BI}\n")
    if (den["uni"], den["bi"]) != (UNI, BI):
        print(f"WARN recounted denominators {den['uni']}/{den['bi']} differ from the README's {UNI}/{BI}", file=sys.stderr)
    print(open(f"{a.out}/denominators.csv").read())
    print(open(f"{a.out}/summary.csv").read())

main()
