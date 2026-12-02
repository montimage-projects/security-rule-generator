#!/usr/bin/env python3
"""Post-hoc profile of the attack packets in each execute part, to explain misses.
Run only after scores are final; its output must not feed back into the rules.

Usage: profile.py > attack_profile.tsv
Per capture: execute-part attack packets, their span and rate, the top
(proto, dst port) pairs, the top talkers and the ARP share.
The share of frames cut to the 200-byte snap is counted by posthoc.sh
(cut_frames.tsv).
"""
import csv, gzip, os
from collections import Counter

EXP = os.environ.get("KIT_EXP", os.path.expanduser("~/experiments/kitsune"))

def labels(p):
    out = []
    for line in open(p):
        v = line.strip().split(",")[-1].strip().strip('"')
        if v in ("0", "1", "0.0", "1.0"):
            out.append(int(float(v)))
    return out

print("\t".join(["capture", "attack_pkts_exec", "span_s", "pkts_per_s", "top_proto_dport", "top_src_dst", "arp_share"]))
for c in csv.DictReader(open(os.path.join(EXP, "captures.tsv")), delimiter="\t"):
    lab, split = labels(c["labels"]), int(c["split"])
    pd, sd, n, t0, t1, arp = Counter(), Counter(), 0, None, None, 0
    with gzip.open(os.path.join(EXP, "pkts", c["name"] + ".tsv.gz"), "rt") as f:
        for line in f:
            r = line.rstrip("\n").split("\t")
            i = int(r[0])
            if i < split or i > len(lab) or not lab[i - 1]:
                continue
            n += 1
            ts = float(r[1]); t0 = ts if t0 is None else t0; t1 = ts
            pr = r[6].split(",")[0] if r[6] else ("arp" if r[9] else "l2")
            arp += pr == "arp"
            pd[f"{pr}/{r[8]}"] += 1
            sd[f"{r[4] or r[2]}>{r[5] or r[3]}"] += 1
    span = (t1 - t0) if n else 0
    print("\t".join(map(str, [c["name"], n, f"{span:.1f}", f"{n / span:.1f}" if span else "",
        ";".join(f"{k}:{v}" for k, v in pd.most_common(6)),
        ";".join(f"{k}:{v}" for k, v in sd.most_common(4)), f"{arp / n:.3f}" if n else ""])))
