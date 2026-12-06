import csv,glob,os,re,sys
b, old = sys.argv[1:3]; m = {}
for e,d in (("snort","rules"),("suricata","rules-suricata")):
    for fn in glob.glob(f"{b}/{d}/*.rules"):
        t = re.search(r"T\d{4}(?:\.\d{3})?", os.path.basename(fn)).group(0)
        for l in open(fn):
            if l.lstrip().startswith("#"): continue
            for s in re.findall(r"\bsid\s*:\s*(\d+)", l): m[(e,s)] = t
for f in (f"{old}/crossfire/hits.csv",):
    for r in csv.DictReader(open(f)): m.setdefault((r["engine"], r["sid"]), r["sid_technique"])
for r in csv.DictReader(open(f"{old}/pilot-pcaps/per_sid.csv")): m.setdefault((r["ruleset"], r["sid"]), r["sid_technique"])
for (e,s),t in sorted(m.items()): print(f"{e}:{s}\t{t}")
