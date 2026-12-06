import gzip,glob,os,ipaddress,collections,sys
F=os.environ.get("FP_OUT") or os.path.expanduser("~/experiments/attack-us26-b2/eval/fp/out")
want={("snort","1091203"),("snort","1091315"),("suricata","1092342"),("suricata","1092341"),("suricata","1092108"),("suricata","1092107"),("suricata","1092104"),("suricata","1092203"),("suricata","1092106"),("suricata","1092340"),("suricata","1092101"),("suricata","1092113"),("suricata","1092207"),("mmt","341"),("mmt","320"),("mmt","332"),("mmt","345"),("mmt","350"),("suricata","1092222"),("suricata","1092223"),("suricata","1092207")}
P=lambda a: (ipaddress.ip_address(a).is_private if a else None)
st=collections.defaultdict(lambda: collections.defaultdict(collections.Counter))
for rs in ("snort","suricata","mmt"):
  for f in glob.glob(f"{F}/{rs}/*/alerts.tsv.gz"):
    for l in gzip.open(f,"rt"):
      p=l.rstrip("\n").split("\t")
      if len(p)<7 or p[0]=="ts": continue
      ts,sid,proto,src,sp,dst,dp=p[:7]
      if (rs,sid) not in want: continue
      try: d="%s->%s"%("priv" if P(src) else "pub","priv" if P(dst) else "pub")
      except Exception: d="?"
      s=st[(rs,sid)]; s["dir"][d]+=1; s["proto"][proto]+=1; s["dport"][dp]+=1; s["sport"][sp]+=1
for k in sorted(st):
  s=st[k]; print(k[0],k[1],"dir",dict(s["dir"].most_common(3)),"proto",dict(s["proto"].most_common(2)),"dport",s["dport"].most_common(4),"sport",s["sport"].most_common(3))