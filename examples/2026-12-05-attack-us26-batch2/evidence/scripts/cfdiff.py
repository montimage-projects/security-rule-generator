import csv,sys
from collections import defaultdict
old, new = sys.argv[1:3]
def load(f):
    d = {}; an = {}
    for r in csv.DictReader(open(f), delimiter="\t"):
        an[(r["engine"], r["trace"])] = r["analyzed"]
        if r["sid"]: d[(r["engine"], r["trace"], r["sid"])] = int(r["alerts"])
    return d, an
o, ao = load(old); n, an = load(new)
common = {k for k in ao}
print("packets changed on common traces:", [(k, ao[k], an.get(k)) for k in common if ao[k] != an.get(k)][:20])
for k in sorted(set(o) | set(n)):
    if (k[0], k[1]) not in common: continue
    if o.get(k, 0) != n.get(k, 0): print("DIFF", k, o.get(k, 0), "->", n.get(k, 0))
newt = sorted({(e, t) for (e, t) in an if (e, t) not in common})
print("new traces:", len(newt) // 3)
for k in sorted(n):
    if (k[0], k[1]) not in common and n[k] > 0: print("NEWHIT", k, n[k])
