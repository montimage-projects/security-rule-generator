#!/usr/bin/env python3
"""Compare per-capture detection with the paper's Table 4 (incident-level detection per technique).

Usage: table4.py <detection.csv> > table4_compare.csv
Table 4 is per technique over all its pcaps (110 in the paper); the published tarball holds only
the CIC2018-derived ones. Agreement can only be checked where the paper's cell is all-detected
(every pcap, "all") or none ("none"); for k/n cells the pcaps behind k are not named.
"""
import csv, sys
from collections import defaultdict

# technique: (pcaps in the paper, RS2 = ET Open default, RS5 = ET Open max), from Table 4
T4 = {"T1046": (3, "all", "all"), "T1190": (5, "all", "all"), "T1203": (1, "all", "all"),
      "T1210": (3, "1/3", "all"), "T1498": (8, "2/8", "all")}
BASE = {"et2-default": 1, "et2-max": 2, "et2-max-nodeleted": 2, "et-suricata": 1}   # paper column each ruleset is compared with

det = defaultdict(dict)
for r in csv.DictReader(open(sys.argv[1])):
    if r["ruleset"] in BASE:
        det[r["technique"]].setdefault(r["capture"], {})[r["ruleset"]] = r["detected"] == "1"
w = csv.writer(sys.stdout)
w.writerow(["technique", "paper_pcaps", "pilot_pcaps", "paper_RS2", "paper_RS5", "ruleset", "paper_cell",
            "pilot_detected", "check"])
for t, (n, rs2, rs5) in T4.items():
    caps = det.get(t, {})
    for rs, col in BASE.items():
        k = sum(1 for c in caps.values() if c.get(rs))
        m = sum(1 for c in caps.values() if rs in c)
        cell = (rs2, rs5)[col - 1]
        if m == 0:
            chk = "not run"
        elif cell == "all":
            chk = "agrees" if k == m else "differs"
        elif cell == "none":
            chk = "agrees" if k == 0 else "differs"
        else:
            num = int(cell.split("/")[0])
            # the paper does not say which of its n pcaps make up k: only "k_pilot <= k" is checkable
            chk = "consistent (uncheckable)" if k <= num else "more than paper"
        w.writerow([t, n, m, rs2, rs5, rs, cell, f"{k}/{m}", chk])
