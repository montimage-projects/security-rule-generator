#!/usr/bin/env python3
import json, os, re, glob, csv, sys
E = os.path.expanduser("~/workspace/montimage-projects/security-rule-generator-tii/experiments/tii-ssrc-23/eval")
TD = f"{E}/flow-truth/tuples"; LBL = f"{E}/flow-truth/labels.tsv"
BENIGN = {"Audio","Background","Text","Video","Benign","Normal"}

pcaps = {}
for fn in sorted(os.listdir(TD)):
    if fn.endswith(".tuples"):
        with open(f"{TD}/{fn}") as f:
            pcaps[fn[:-7]] = set(x.strip() for x in f if x.strip())
union = set().union(*pcaps.values())
print(f"pcaps={len(pcaps)} union_tuples={len(union)}", file=sys.stderr)

lab = {}
with open(LBL) as f:
    for row in csv.reader(f, delimiter="\t"):
        if len(row) < 4 or row[0] not in union: continue
        lab.setdefault(row[0], set()).add((row[2].strip(), row[3].strip()))
print(f"labeled_in_scope={len(lab)}", file=sys.stderr)

def rev(t):
    a = t.split("-")
    return f"{a[1]}-{a[0]}-{a[3]}-{a[2]}-{a[4]}" if len(a)==5 else t
def k4(t):
    a = t.split("-"); return (a[0],a[1],a[3],a[4])

def parse_snort(p):
    for line in open(p, errors="replace"):
        if '"sid"' not in line: continue
        try: j = json.loads(line)
        except Exception: continue
        pr = {"TCP":6,"UDP":17,"ICMP":1}.get(str(j.get("proto","")).upper(),0)
        yield str(j.get("sid")), f'{j.get("src_addr")}-{j.get("dst_addr")}-{j.get("src_port") or 0}-{j.get("dst_port") or 0}-{pr}', False

def parse_suri(p):
    for line in open(p, errors="replace"):
        if '"alert"' not in line: continue
        try: j = json.loads(line)
        except Exception: continue
        if j.get("event_type") != "alert": continue
        pr = {"TCP":6,"UDP":17,"ICMP":1}.get(str(j.get("proto","")).upper(),0)
        yield str(j.get("alert",{}).get("signature_id")), f'{j.get("src_ip")}-{j.get("dest_ip")}-{j.get("src_port") or 0}-{j.get("dest_port") or 0}-{pr}', False

def parse_mmt(p):
    for line in open(p, errors="replace"):
        m = re.search(r',(\d+),"detected"', line)
        if not m: continue
        try: j = json.loads(line[line.find("{"):])
        except Exception: continue
        attrs = {}
        for v in j.values():
            for a in v.get("attributes", []): attrs[a[0]] = a[1]
        if "tcp.dest_port" in attrs or "tcp.flags" in attrs or "tcp.src_port" in attrs: pr = 6
        elif "udp.dest_port" in attrs or "udp.src_port" in attrs: pr = 17
        elif "icmp.type" in attrs or "icmp.code" in attrs: pr = 1
        elif "gre.proto" in attrs: pr = 47
        else: pr = int(attrs.get("ip.proto", 0) or 0)
        dp = attrs.get("tcp.dest_port", attrs.get("udp.dest_port", 0))
        yield m.group(1), f'{attrs.get("ip.src","?")}-{attrs.get("ip.dst","?")}-0-{dp}-{pr}', True

w = csv.writer(open(f"{E}/flow-truth/flow_matrix.csv","w"))
w.writerow(["pcap","label","engine","detected","missed","fp_benign"])
detail = open(f"{E}/flow-truth/missed_flows.txt","w")
for name, tups in sorted(pcaps.items()):
    flows = {t: lab.get(t) or lab.get(rev(t)) for t in tups}
    idx4, idx3, idx2 = {}, {}, {}
    for t in tups:
        for c in (t, rev(t)):
            a = c.split("-")
            idx4.setdefault((a[0],a[1],a[3],a[4]),set()).add(t)
            idx3.setdefault((a[0],a[1],a[4]),set()).add(t)
            idx2.setdefault((a[0],a[1]),set()).add(t)
    det = {e:set() for e in ("snort","suricata","mmt")}
    src = {"snort": f"{E}/out/snort/{name}/alert_json.txt",
           "suricata": f"{E}/out/suricata/{name}/eve.json"}
    for eng, p in src.items():
        if not os.path.exists(p): continue
        parser = parse_snort if eng=="snort" else parse_suri
        for sid, t, _ in parser(p):
            for c in (t, rev(t)):
                if c in flows: det[eng].add(c)
    mmts = glob.glob(f"{E}/out/mmt/{name}/mmt-security-*.csv")
    if mmts:
        for prop, t, _ in parse_mmt(mmts[0]):
            a = t.split("-")
            if a[0]=="?" or a[1]=="?": continue
            if a[4]!="0" and a[3]!="0":
                cand = idx4.get((a[0],a[1],a[3],a[4]),set()) | idx4.get((a[1],a[0],a[3],a[4]),set())
            elif a[4]!="0":
                cand = idx3.get((a[0],a[1],a[4]),set()) | idx3.get((a[1],a[0],a[4]),set())
            else:
                cand = idx2.get((a[0],a[1]),set()) | idx2.get((a[1],a[0]),set())
            det["mmt"] |= cand
    agg = {}
    for t, l in flows.items():
        if not l:
            lbl = "UNLABELED"; atk = None
        else:
            lbl = "|".join(sorted(s for _, s in l))
            atk = not all(ty in BENIGN for ty, _ in l)
        for e in det:
            k = (lbl, e); a = agg.setdefault(k, [0,0,0])
            if t in det[e]:
                if atk: a[0]+=1
                elif atk is False: a[2]+=1
            else:
                if atk: a[1]+=1
        if atk is None:
            detail.write(f"{name}\tUNLABELED\t{t}\n")
        elif atk and t not in det["snort"]:
            detail.write(f"{name}\t{lbl}\t{t}\n")
    for (lbl, e), (tp, fn, fp) in sorted(agg.items()):
        w.writerow([name, lbl, e, tp, fn, fp])
detail.close()
print("done", file=sys.stderr)
