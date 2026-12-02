#!/usr/bin/env python3
"""Describe every pcap available in the dataset: one row per capture.

Usage: captures.py <attacks dir>  > captures.tsv
Columns: name, pcap, flows_csv, technique, subtechnique, origin, attack, packets, tactic,
technique_name, protocol, tool, csv_flows, csv_attack_flows (both from Attack_pcaps.csv),
label_rule, pairs, P, C, L, U (from the flow CSV through flows.py), first_ts, last_ts (capinfos).
No addresses are written. pcap/flows paths are written with ~ for $HOME.
"""
import csv, glob, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import flows

A = sys.argv[1]
meta = {}
with open(os.path.join(A, "Attack_pcaps.csv"), newline="", encoding="utf-8-sig", errors="replace") as f:
    for r in csv.DictReader(f, delimiter=";"):
        meta[r["pcap"].strip()] = {k.strip(): (v or "").strip() for k, v in r.items()}
home = os.path.expanduser("~")
cols = ["name", "pcap", "flows_csv", "technique", "subtechnique", "origin", "attack", "packets", "tactic",
        "technique_name", "protocol", "tool", "csv_flows", "csv_attack_flows", "label_rule", "pairs",
        "P", "C", "L", "U", "first_ts", "last_ts"]
print("\t".join(cols))
for p in sorted(glob.glob(os.path.join(A, "pcaps", "**", "*.pcap*"), recursive=True)):
    name = os.path.basename(p).rsplit(".", 1)[0]
    m = meta.get(name, {})
    fc = os.path.join(A, "flows", name + ".csv")
    out = subprocess.run(["capinfos", "-c", "-a", "-e", "-S", "-T", "-r", p], capture_output=True, text=True).stdout.strip().split("\t")
    pk, t0, t1 = (out[1], out[2], out[3]) if len(out) >= 4 else ("?", "", "")
    fl, st = flows.load(fc) if os.path.exists(fc) else ([], {"label_rule": "no-csv", "flows": 0, "types": {}})
    t = st.get("types", {})
    row = [name, p.replace(home, "~"), fc.replace(home, "~"), m.get("ID Technique", ""), m.get("ID Subtechnique", ""),
           m.get("Origin", ""), m.get("Attack", ""), pk, m.get("Tactic", ""), m.get("Technique", ""),
           m.get("Attack protocol", ""), m.get("Attack tool", ""), m.get("#Flows", ""), m.get("#Attack_flows", ""),
           st["label_rule"], st["flows"], t.get("P", 0), t.get("C", 0), t.get("L", 0), t.get("U", 0) + t.get("?", 0), t0, t1]
    print("\t".join(str(x).replace("\t", " ") for x in row))
