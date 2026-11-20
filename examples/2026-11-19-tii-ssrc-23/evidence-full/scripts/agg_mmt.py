#!/usr/bin/env python3
# Aggregate an mmt-security CSV alert file into:
#   <out>/counts.tsv   property_id<TAB>alert_count
#   <out>/tuples.tsv   property_id<TAB>src-dst-0-dport-proto<TAB>alert_count
#   <out>/sample.txt   first 50 raw alert lines
# Usage: agg_mmt.py <csv_file> <out_dir>
import json, re, sys, os
from collections import Counter

def main():
    path, out = sys.argv[1], sys.argv[2]
    counts, tuples = Counter(), Counter()
    sample, bad = [], 0
    with open(path, errors="replace") as f:
        for line in f:
            m = re.search(r',(\d+),"detected"', line)
            if not m:
                continue
            prop = m.group(1)
            counts[prop] += 1
            try:
                j = json.loads(line[line.find("{"):])
            except ValueError:
                bad += 1
                j = None
            t = "?-?-0-0-0"
            if j is not None:
                attrs = {}
                for v in j.values():
                    for a in v.get("attributes", []):
                        attrs[a[0]] = a[1]
                if any(k in attrs for k in
                       ("tcp.dest_port", "tcp.flags", "tcp.src_port")):
                    pr = 6
                elif any(k in attrs for k in ("udp.dest_port", "udp.src_port")):
                    pr = 17
                elif "icmp.type" in attrs or "icmp.code" in attrs:
                    pr = 1
                elif "gre.proto" in attrs:
                    pr = 47
                else:
                    try:
                        pr = int(attrs.get("ip.proto", 0) or 0)
                    except (TypeError, ValueError):
                        pr = 0
                dp = attrs.get("tcp.dest_port", attrs.get("udp.dest_port", 0))
                t = f'{attrs.get("ip.src","?")}-{attrs.get("ip.dst","?")}-0-{dp}-{pr}'
            tuples[(prop, t)] += 1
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
    print(f"agg mmt: alerts={sum(counts.values())} props={len(counts)} "
          f"tuples={len(tuples)} bad={bad}")

main()
