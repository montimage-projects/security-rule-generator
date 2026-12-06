import os,glob,csv,sys
E=os.environ.get("E") or os.path.expanduser("~/experiments/attack-us26-b2/eval")
w=csv.writer(sys.stdout,delimiter="\t")
w.writerow(["engine","trace","rc","analyzed","sid","alerts"])
for rs in ("snort","suricata","mmt"):
  for d in sorted(glob.glob(f"{E}/out/{rs}/*__*")):
    n=os.path.basename(d); st=open(f"{d}/status").read()
    kv=dict(x.split("=",1) for x in st.replace("\n","\t").split("\t") if "=" in x)
    rows=[l.rstrip("\n").split("\t") for l in open(f"{d}/counts_raw.tsv")] if os.path.exists(f"{d}/counts_raw.tsv") else []
    rows=[r for r in rows if r and r[0]!="sid"]
    if not rows: w.writerow([rs,n,kv.get("rc"),kv.get("analyzed"),"",0])
    for r in rows: w.writerow([rs,n,kv.get("rc"),kv.get("analyzed"),r[0],r[1]])