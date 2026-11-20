#!/usr/bin/env python3
# Stream-aggregate snort alert_json.txt or suricata eve.json into:
#   <out>/counts.tsv   sid<TAB>alert_count
#   <out>/tuples.tsv   sid<TAB>src-dst-sport-dport-proto<TAB>alert_count
#   <out>/sample.txt   first 50 raw alert lines
# Usage: agg_ids.py {snort|suricata} <alerts_file> <out_dir>
import json, sys, os, re
from collections import Counter

PROTO = {"TCP": 6, "UDP": 17, "ICMP": 1, "ICMPV6": 58, "ICMP6": 58,
         "GRE": 47, "SCTP": 132}

def fields_snort(j):
    pr = PROTO.get(str(j.get("proto", "")).upper(), 0)
    return (str(j.get("sid")),
            j.get("src_addr"), j.get("src_port") or 0,
            j.get("dst_addr"), j.get("dst_port") or 0, pr)

def fields_suri(j):
    a = j.get("alert") or {}
    pr = PROTO.get(str(j.get("proto", "")).upper(), 0)
    return (str(a.get("signature_id")),
            j.get("src_ip"), j.get("src_port") or 0,
            j.get("dest_ip"), j.get("dest_port") or 0, pr)

def main():
    eng, path, out = sys.argv[1], sys.argv[2], sys.argv[3]
    counts, tuples = Counter(), Counter()
    nsample, bad, nlines = 0, 0, 0
    get = fields_snort if eng == "snort" else fields_suri
    sample = []
    with open(path, errors="replace") as f:
        for line in f:
            nlines += 1
            if '"alert"' not in line and '"sid"' not in line:
                continue
            try:
                j = json.loads(line)
            except ValueError:
                bad += 1
                continue
            if eng == "suricata" and j.get("event_type") != "alert":
                continue
            sid, s, sp, d, dp, pr = get(j)
            t = f"{s}-{d}-{sp}-{dp}-{pr}"
            counts[sid] += 1
            tuples[(sid, t)] += 1
            if len(sample) < 50:
                sample.append(line.rstrip())
    os.makedirs(out, exist_ok=True)
    with open(f"{out}/counts.tsv", "w") as f:
        for sid, c in sorted(counts.items(), key=lambda x: int(x[0])):
            f.write(f"{sid}\t{c}\n")
    with open(f"{out}/tuples.tsv", "w") as f:
        for (sid, t), c in sorted(tuples.items()):
            f.write(f"{sid}\t{t}\t{c}\n")
    with open(f"{out}/sample.txt", "w") as f:
        f.write("\n".join(sample) + ("\n" if sample else ""))
    total = sum(counts.values())
    print(f"agg {eng}: lines={nlines} alerts={total} sids={len(counts)} "
          f"tuples={len(tuples)} bad={bad}")

main()
