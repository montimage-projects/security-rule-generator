#!/usr/bin/env python3
"""Packet-level scoring of every ruleset on every Kitsune capture (issue #89).

Usage: score.py [--window SECONDS] [--rulesets snort,suricata,mmt,et-suricata,...] [--only NAME] [--outdir DIR]
Reads $KIT_EXP/captures.tsv, $KIT_EXP/pkts/<name>.tsv.gz, the labels CSV and
$KIT_EXP/out/<ruleset>/<name>/alerts.tsv.gz.  Writes scores.csv, detection.csv and
scores-roc.csv under --outdir (default $KIT_OUT, else $KIT_EXP).

Only the execute part (packet index >= split) is scored. Train-part alerts are
counted separately (dev numbers), never folded into the scores.

A packet counts as detected when an alert attributable to it fired:
  pkt     the alert was raised on this very packet (Snort pkt_num, Suricata
          pcap_cnt). Not defined for MMT, which reports incidents.
  strict  an execute-part alert carries the packet's bidirectional 5-tuple
          (proto, {ip:port, ip:port}); for ARP the sender (MAC, IP) binding.
          MMT alerts without both ports fall back to (proto, {ip, ip}).
  pair    an execute-part alert on the same host pair ({ip, ip}; ARP: {sender ip, target
          ip}; non-IP: {mac, mac}) within +-WINDOW seconds of the packet.
          MMT ARP alerts (rule 257) name only the sender (MAC, IP), no target IP:
          they go to a separate sender-IP index, and an ARP packet counts as
          detected when its sender or target IP is such an alerted sender IP with
          an execute-part alert within +-WINDOW seconds.
MMT/incident rows with no packet number and a timestamp that is not a number
are skipped and counted on stderr.
Binary AUC = (TPR + 1 - FPR) / 2, the single ROC point of a binary detector.

Added after the first run (issue #98), written to a separate file, scores-roc.csv,
so scores.csv and detection.csv (pkt/strict/pair) are byte for byte unchanged.
A binary detector gives one ROC point, so its AUC is capped at (TPR + 1 - FPR) / 2;
the paper (Fig. 9) also reports TPR at a fixed FPR, which these columns add:
  step TPR@FPR  per attribution: TPR when the attribution's FPR meets the bound, else 0.
          tpr_at_fpr0 needs fp == 0; tpr_at_fpr0001 needs fp / (fp + tn) <= 0.001
          (compared on integers). NaN when there are no positives or no negatives.
  host-tag  an execute-part alert (the same alerts pkt/strict/pair use) tags the
          hosts it names: src/dst IP, src/dst MAC and ARP sender/target IP. For
          Snort/Suricata the alert's own fields and those of the packet it was
          raised on (pkt_num/pcap_cnt) both count. Broadcast, multicast and
          all-zero MACs, multicast/broadcast IPs (224.0.0.0/4, 255.255.255.255,
          ff00::/8) and 0.0.0.0/:: name no host and tag nothing. An execute-part
          packet is detected when any of its hosts (ip_src, ip_dst, eth_src,
          eth_dst, arp_sip, arp_tip) was tagged at or before the packet's time.
          Unlike whatif.py B_taint, MACs and ARP IPs count and train-part alerts
          never tag.
  swept score  per execute-part packet, the number of execute-part alerts that
          name any of its hosts (same host keys as host-tag) with alert time in
          [t - WINDOW, t] (causal; each alert counted once per packet). It is an
          alert-count proxy: the alert tables store no severity.
  swept AUC  the exact Mann-Whitney statistic of that score over the execute
          part: P(s+ > s-) + 0.5 P(s+ = s-) for a random attack packet s+ and a
          random benign packet s-.
  swept TPR@FPR  the highest TPR over the thresholds "score >= k" (k an observed
          score, or +inf for flag nothing) whose FPR meets the bound (fp == 0,
          resp. fp / negatives <= 0.001). NaN when there are no positives or no
          negatives.
scores-roc.csv has one row per existing attribution (its tallies, step TPR@FPR,
empty swept_* cells) and one host-tag row carrying the swept_* values.
"""
import argparse, bisect, csv, gzip, os, sys
from array import array
from collections import Counter, defaultdict
from itertools import combinations

FPR0, FPR0001 = (0, 1), (1, 1000)   # FPR bounds as exact fractions (num, den)
NAN = float("nan")

def pkeys(r):
    """r = packet row fields -> (key5, key3, arpkey, pairkey)."""
    _, _, es, ed, s, d, pr, sp, dp, asip, atip = (r + [""] * 11)[:11]
    if s and d:
        pr = pr.split(",")[0]
        if pr in ("6", "17") and sp and dp:
            a, b = sorted([(s, sp.split(",")[0]), (d, dp.split(",")[0])])
            k5 = (pr, a, b)
        else:
            k5 = (pr,) + tuple(sorted([s, d]))
        return k5, (pr,) + tuple(sorted([s, d])), None, frozenset((s, d))
    if asip:
        return None, None, ("arp", es.lower(), asip), frozenset((asip, atip))
    return None, None, None, frozenset((es.lower(), ed.lower()))

def arp_ips(r):
    """ARP packet row -> (sender ip, target ip)."""
    return tuple((r + [""] * 11)[9:11])

def near(tl, ts, w):
    """True when the sorted time list tl holds a time within ts +- w."""
    if not tl:
        return False
    j = bisect.bisect_left(tl, ts - w)
    return j < len(tl) and tl[j] <= ts + w

def hosts(*vals):
    """Host keys named by IP/MAC fields: MACs lowercased; empty, '-', group and unspecified addresses dropped."""
    out = set()
    for v in vals:
        v = (v or "").strip().lower()
        if v in ("", "-", "0.0.0.0", "::"):   # unspecified addresses name no host
            continue
        if len(v) == 17 and v[2] == ":":   # MAC: odd first octet = multicast/broadcast
            if int(v[:2], 16) & 1 or v == "00:00:00:00:00:00":
                continue
        elif ":" in v:   # IPv6
            if v.startswith("ff"):
                continue
        elif v.split(".", 1)[0].isdigit() and int(v.split(".", 1)[0]) >= 224:   # IPv4 multicast, broadcast
            continue
        out.add(v)
    return out

def fpr_ok(fp, neg, bound):
    """fp / neg <= bound, compared on integers."""
    return fp * bound[1] <= bound[0] * neg

def step_tpr_at(tp, fn, fp, tn, bound):
    """Binary detector: its TPR when its FPR meets the bound, else 0."""
    if not tp + fn or not fp + tn:
        return NAN
    return tp / (tp + fn) if fpr_ok(fp, fp + tn, bound) else 0.0

def mw_auc(pos, neg):
    """Mann-Whitney AUC from score histograms {score: count}: P(s+ > s-) + 0.5 P(s+ = s-)."""
    P, N = sum(pos.values()), sum(neg.values())
    if not P or not N:
        return NAN
    below, num = 0, 0
    for k in sorted(set(pos) | set(neg)):
        num += pos.get(k, 0) * (2 * below + neg.get(k, 0))
        below += neg.get(k, 0)
    return num / (2 * P * N)

def swept_tpr_at(pos, neg, bound):
    """Highest TPR over thresholds score >= k (k observed, or +inf) whose FPR meets the bound."""
    P, N = sum(pos.values()), sum(neg.values())
    if not P or not N:
        return NAN
    best, tp, fp = 0.0, 0, 0
    for k in sorted(set(pos) | set(neg), reverse=True):
        tp += pos.get(k, 0)
        fp += neg.get(k, 0)
        if not fpr_ok(fp, N, bound):
            break
        best = tp / P
    return best

def swept_score(ph, X, ts, w):
    """Execute-part alerts naming any of the packet's hosts ph in [ts - w, ts], each counted once
    (inclusion-exclusion over the alert-time index of every host subset)."""
    sub = X["sub"]
    def n(T):
        v = sub.get(T)
        return bisect.bisect_right(v, ts) - bisect.bisect_left(v, ts - w) if v else 0
    live = sorted(h for h in ph if n((h,)))
    score = 0
    for m in range(1, len(live) + 1):
        for T in combinations(live, m):
            score += n(T) if m % 2 else -n(T)
    return score

def load_labels(path):
    out = []
    with open(path) as f:
        for line in f:
            v = line.strip().split(",")[-1].strip().strip('"')
            if v in ("0", "1", "0.0", "1.0"):
                out.append(int(float(v)))
    return out

def rows(path):
    with gzip.open(path, "rt") as f:
        for line in f:
            yield line.rstrip("\n").split("\t")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--window", type=float, default=60.0)
    ap.add_argument("--rulesets", default="snort,suricata,mmt,et-suricata,comm-snort,snort-inspectors,suricata-events,hunting-suricata,pt-suricata")
    ap.add_argument("--out", default="out", help="replay dir under $KIT_EXP (out, or out-repaired)")
    ap.add_argument("--only", help="score one capture; writes score-parts/<name>.{scores,detection,roc}.csv")
    EXP = os.environ.get("KIT_EXP", os.path.expanduser("~/experiments/kitsune"))
    ap.add_argument("--outdir", default=os.environ.get("KIT_OUT") or EXP, help="where every output goes (default $KIT_OUT, else $KIT_EXP)")
    a = ap.parse_args()
    OUT = a.outdir
    sets = a.rulesets.split(",")
    caps = list(csv.DictReader(open(os.path.join(EXP, "captures.tsv")), delimiter="\t"))
    if a.only:
        caps = [c for c in caps if c["name"] == a.only]
        os.makedirs(os.path.join(OUT, "score-parts"), exist_ok=True)
        sp, dp, rp = (os.path.join(OUT, "score-parts", f"{a.only}.{a.out}.{k}.csv") for k in ("scores", "detection", "roc"))
    else:
        os.makedirs(OUT, exist_ok=True)
        sp, dp, rp = (os.path.join(OUT, f"{k}{a.out[3:]}.csv") for k in ("scores", "detection", "scores-roc"))
    sc = open(sp, "w", newline="")
    dc = open(dp, "w", newline="")
    rc = open(rp, "w", newline="")
    sw, dw, rw = csv.writer(sc), csv.writer(dc), csv.writer(rc)
    rw.writerow(["capture", "ruleset", "attribution", "tp", "fn", "fp", "tn", "tpr", "fpr", "tpr_at_fpr0", "tpr_at_fpr0001",
                 "swept_auc", "swept_tpr_at_fpr0", "swept_tpr_at_fpr0001", "window_s"])
    sw.writerow(["capture", "ruleset", "attribution", "tp", "fn", "fp", "tn", "tpr", "fpr", "auc_binary", "window_s"])
    dw.writerow(["capture", "ruleset", "alerts_total", "alerts_train", "alerts_exec", "alerts_before_attack",
                 "alerts_benign_pkts", "first_attack_idx", "first_attack_ts", "first_alert_after_attack_ts",
                 "time_to_first_alert_s", "detected_attack"])
    for c in caps:
        name, split = c["name"], int(c["split"])
        labels = load_labels(c["labels"])
        tbl = os.path.join(EXP, "pkts", name + ".tsv.gz")
        # 1. alerts of every ruleset; packet numbers to resolve against the table
        al = {}
        need = set()
        for rs in sets:
            p = os.path.join(EXP, a.out, rs, name, "alerts.tsv.gz")
            if not os.path.exists(p):
                continue
            lst = [r for r in rows(p)]
            al[rs] = lst
            for r in lst:
                if r[0] not in ("-", ""):
                    need.add(int(r[0]))
        # 2. one pass: timestamps of split / first attack, rows of alerted packets
        res, split_ts, first_attack, first_attack_ts = {}, None, 0, None
        for r in rows(tbl):
            i = int(r[0])
            if i == split:
                split_ts = float(r[1])
            if not first_attack and i <= len(labels) and labels[i - 1] == 1:
                first_attack, first_attack_ts = i, float(r[1])
            if i in need:
                res[i] = r
        if split_ts is None:
            print(f"{name}: split {split} beyond the capture", file=sys.stderr)
            continue
        # 3. per-ruleset indexes
        idx = {}
        for rs, lst in al.items():
            pk, s5, s3, sarp, pair = set(), set(), set(), set(), defaultdict(list)
            times, own_lab, arpsnd, skipped = [], [], defaultdict(list), 0
            tag, sub = {}, defaultdict(lambda: array("d"))   # host -> first tag ts; host subset -> alert times
            for r in lst:
                if r[0] not in ("-", ""):
                    pr = res.get(int(r[0]))
                    if pr is None:
                        continue
                    n, ts = int(r[0]), float(pr[1])
                    k5, k3, ka, kp = pkeys(pr)
                    z, q = (r + [""] * 12)[:12], (pr + [""] * 11)[:11]
                    hk = hosts(z[4], z[6], z[8], z[9], q[2], q[3], q[4], q[5], q[9], q[10])
                    own_lab.append(labels[n - 1] if n <= len(labels) else 0)
                    exe = n >= split
                    if exe:
                        pk.add(n)
                else:   # MMT incident: keys from the alert's attributes
                    try:
                        n, ts = None, float(r[1] or 0)
                    except ValueError:   # e.g. an ISO timestamp: no way to place it in the capture
                        skipped += 1
                        continue
                    _, _, _, pr_, s, sp, d, dp, smac, dmac, asip, atip = (r + [""] * 12)[:12]
                    pr_ = "" if pr_ in ("0", "") else str(pr_)
                    hk = hosts(s, d, smac, dmac, asip, atip)
                    if pr_ == "arp" or asip:
                        k5 = k3 = None
                        ka = ("arp", smac.lower(), asip) if asip else None
                        if asip and not atip:   # sender only (MMT 257): sender-IP index, not a pair
                            kp = None
                            if ts >= split_ts:
                                arpsnd[asip].append(ts)
                        else:
                            kp = frozenset((asip, atip)) if asip else frozenset((smac.lower(), dmac.lower()))
                    elif s and d:
                        ka = None
                        if pr_ in ("6", "17") and sp and dp:
                            x, y = sorted([(s, str(sp)), (d, str(dp))])
                            k5 = (pr_, x, y)
                        else:
                            k5 = None
                        k3 = (pr_ or "*",) + tuple(sorted([s, d]))
                        kp = frozenset((s, d))
                    else:
                        k5 = k3 = ka = None
                        kp = frozenset((smac.lower(), dmac.lower())) if smac else None
                    exe = ts >= split_ts
                    own_lab.append(None)
                times.append(ts)
                if exe:
                    if k5 is not None and n is not None:
                        s5.add(k5)
                    elif k5 is not None:
                        s5.add(k5)
                    elif k3 is not None:
                        s3.add(k3)
                    if ka is not None:
                        sarp.add(ka)
                    if kp is not None:
                        pair[kp].append(ts)
                    hl = sorted(hk)
                    for h in hl:
                        if h not in tag or ts < tag[h]:
                            tag[h] = ts
                    for m in range(1, len(hl) + 1):
                        for T in combinations(hl, m):
                            sub[T].append(ts)
            for v in pair.values():
                v.sort()
            for v in arpsnd.values():
                v.sort()
            if skipped:
                print(f"{name} {rs}: skipped {skipped} incident rows without packet number or numeric ts",
                      file=sys.stderr)
            # pkt attribution exists for every packet-level engine, alerts or not; MMT reports incidents
            idx[rs] = dict(pk=pk, s5=s5, s3=s3, sarp=sarp, pair=pair, arpsnd=arpsnd, times=sorted(times), own=own_lab,
                           ids=rs != "mmt", tag=tag, sub={T: array("d", sorted(v)) for T, v in sub.items()})
        # 4. score the execute part
        cnt = {(rs, at): [0, 0, 0, 0] for rs in idx for at in ("pkt", "strict", "pair")}
        hcnt = {rs: [0, 0, 0, 0] for rs in idx}
        hist = {rs: (Counter(), Counter()) for rs in idx}   # swept score -> packets (attack, benign)
        W = a.window
        for r in rows(tbl):
            i = int(r[0])
            if i < split:
                continue
            y = labels[i - 1] if i <= len(labels) else 0
            ts = float(r[1])
            k5, k3, ka, kp = pkeys(r)
            q = (r + [""] * 11)[:11]
            ph = hosts(q[2], q[3], q[4], q[5], q[9], q[10])
            for rs, X in idx.items():
                tg = X["tag"]
                hd = any(h in tg and tg[h] <= ts for h in ph)
                v = hcnt[rs]
                if y and hd: v[0] += 1
                elif y: v[1] += 1
                elif hd: v[2] += 1
                else: v[3] += 1
                hist[rs][0 if y else 1][swept_score(ph, X, ts, W) if tg else 0] += 1
                det = {
                    "pkt": i in X["pk"],
                    "strict": (k5 is not None and k5 in X["s5"]) or (k3 is not None and (k3 in X["s3"] or ("*",) + k3[1:] in X["s3"]))
                              or (ka is not None and ka in X["sarp"]),
                }
                det["pair"] = near(X["pair"].get(kp), ts, W)
                if not det["pair"] and ka is not None and X["arpsnd"]:
                    det["pair"] = any(near(X["arpsnd"].get(ip), ts, W) for ip in arp_ips(r) if ip)
                for at, d in det.items():
                    v = cnt[(rs, at)]
                    if y and d: v[0] += 1
                    elif y: v[1] += 1
                    elif d: v[2] += 1
                    else: v[3] += 1
        for (rs, at), (tp, fn, fp, tn) in cnt.items():
            if at == "pkt" and not idx[rs]["ids"]:
                continue
            tpr = tp / (tp + fn) if tp + fn else float("nan")
            fpr = fp / (fp + tn) if fp + tn else float("nan")
            sw.writerow([name, rs, at, tp, fn, fp, tn, f"{tpr:.6f}", f"{fpr:.6f}", f"{(tpr + 1 - fpr) / 2:.5f}", W])
        for rs in idx:
            rows_ = [(at, cnt[(rs, at)]) for at in ("pkt", "strict", "pair") if at != "pkt" or idx[rs]["ids"]]
            for at, (tp, fn, fp, tn) in rows_ + [("host-tag", hcnt[rs])]:
                tpr = tp / (tp + fn) if tp + fn else NAN
                fpr = fp / (fp + tn) if fp + tn else NAN
                sweep = ["", "", ""]
                if at == "host-tag":
                    pos, neg = hist[rs]
                    sweep = [f"{mw_auc(pos, neg):.5f}", f"{swept_tpr_at(pos, neg, FPR0):.6f}",
                             f"{swept_tpr_at(pos, neg, FPR0001):.6f}"]
                rw.writerow([name, rs, at, tp, fn, fp, tn, f"{tpr:.6f}", f"{fpr:.6f}",
                             f"{step_tpr_at(tp, fn, fp, tn, FPR0):.6f}", f"{step_tpr_at(tp, fn, fp, tn, FPR0001):.6f}"]
                            + sweep + [W])
        for rs, X in idx.items():
            t = X["times"]
            n_train = bisect.bisect_left(t, split_ts)
            before = bisect.bisect_left(t, first_attack_ts) if first_attack_ts else len(t)
            after = [x for x in t if first_attack_ts and x >= max(first_attack_ts, split_ts)]
            fa = after[0] if after else ""
            benign = sum(1 for o in X["own"] if o == 0) if X["ids"] else ""
            dw.writerow([name, rs, len(t), n_train, len(t) - n_train, before, benign, first_attack,
                         first_attack_ts or "", fa,
                         f"{fa - max(first_attack_ts, split_ts):.3f}" if fa != "" else "", bool(after)])
        sc.flush(); dc.flush(); rc.flush()
        print(f"scored {name}", file=sys.stderr)

if __name__ == "__main__":
    main()
