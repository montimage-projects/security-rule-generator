#!/usr/bin/env python3
"""Packet-level scoring of every ruleset on every Kitsune capture (issue #89).

Usage: score.py [--window SECONDS] [--rulesets snort,suricata,mmt,et-suricata,...] [--only NAME]
Reads $KIT_EXP/captures.tsv, $KIT_EXP/pkts/<name>.tsv.gz, the labels CSV and
$KIT_EXP/out/<ruleset>/<name>/alerts.tsv.gz.  Writes $KIT_EXP/scores.csv and
$KIT_EXP/detection.csv.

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
"""
import argparse, bisect, csv, gzip, os, sys
from collections import defaultdict

EXP = os.environ.get("KIT_EXP", os.path.expanduser("~/experiments/kitsune"))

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
    ap.add_argument("--only", help="score one capture; writes score-parts/<name>.{scores,detection}.csv")
    a = ap.parse_args()
    sets = a.rulesets.split(",")
    caps = list(csv.DictReader(open(os.path.join(EXP, "captures.tsv")), delimiter="\t"))
    if a.only:
        caps = [c for c in caps if c["name"] == a.only]
        os.makedirs(os.path.join(EXP, "score-parts"), exist_ok=True)
        sp, dp = (os.path.join(EXP, "score-parts", f"{a.only}.{a.out}.{k}.csv") for k in ("scores", "detection"))
    else:
        sp, dp = (os.path.join(EXP, f"{k}{a.out[3:]}.csv") for k in ("scores", "detection"))
    sc = open(sp, "w", newline="")
    dc = open(dp, "w", newline="")
    sw, dw = csv.writer(sc), csv.writer(dc)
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
            for r in lst:
                if r[0] not in ("-", ""):
                    pr = res.get(int(r[0]))
                    if pr is None:
                        continue
                    n, ts = int(r[0]), float(pr[1])
                    k5, k3, ka, kp = pkeys(pr)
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
            for v in pair.values():
                v.sort()
            for v in arpsnd.values():
                v.sort()
            if skipped:
                print(f"{name} {rs}: skipped {skipped} incident rows without packet number or numeric ts",
                      file=sys.stderr)
            # pkt attribution exists for every packet-level engine, alerts or not; MMT reports incidents
            idx[rs] = dict(pk=pk, s5=s5, s3=s3, sarp=sarp, pair=pair, arpsnd=arpsnd, times=sorted(times), own=own_lab,
                           ids=rs != "mmt")
        # 4. score the execute part
        cnt = {(rs, at): [0, 0, 0, 0] for rs in idx for at in ("pkt", "strict", "pair")}
        W = a.window
        for r in rows(tbl):
            i = int(r[0])
            if i < split:
                continue
            y = labels[i - 1] if i <= len(labels) else 0
            ts = float(r[1])
            k5, k3, ka, kp = pkeys(r)
            for rs, X in idx.items():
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
        sc.flush(); dc.flush()
        print(f"scored {name}", file=sys.stderr)

main()
