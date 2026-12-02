#!/usr/bin/env python3
"""Robust loader for the NetworkEnterprise-US26 flow CSVs (attacks/flows/*.csv).

The 110 CSVs are not uniform:
  * header variants: "Flow Number,Seq,...", "\"Flow Number, Seq\",..." (one merged column),
    "Seq,..." only, "Flow Number ,", "Flow Number,,", an extra "Unnamed: 1" column;
  * some rows have one field more than the header (shifted), ports may be floats ("80.0"),
    Protocol is a name (TCP/UDP/ICMP) or a number (0, 2, 58), a few garbage rows exist;
  * flows are unidirectional; the reverse direction usually (not always) follows its forward
    row with an empty Type, but in the floods the order is interleaved.
Columns are found by normalised header name, and each row is re-aligned on its first epoch
timestamp, so a shifted row is read correctly.

Pairing rule: a row is the reverse of an earlier, still unpaired flow when its reversed key
(src,dst,sport,dport,proto swapped) equals that flow's key, the two [start,finish] windows
overlap (+-1 s), and the row's Type is empty or equal to the flow's Type. Otherwise the row
starts a new flow. ICMP keys use (src,dst,icmp_id) as in the dataset README (there is no ICMP
type column in the CSVs).

Types: P = core technique traffic, C = auxiliary, L = legitimate, U = no Type on a row that did
not pair with a typed flow, ? = an unexpected Type value (counted, e.g. "T1105").
Type-less files: when no row in a file has a Type (the two T1498.001 flood CSVs), every flow
gets type P (label_rule=typeless->P). For the pilot floods every flow is attacker host <->
victim:80 (checked), and Attack_pcaps.csv lists them as attack flows.
"""
import csv, re, sys

TOL = 1.0   # seconds of slack on flow windows
PROTO = {"TCP": 6, "UDP": 17, "ICMP": 1, "ICMPV6": 58, "IPV6-ICMP": 58, "ICMP6": 58, "IGMP": 2}
IPRE = re.compile(r"^(\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:.]+)$")
CANON = {"start timestamp": "start", "finish timestamp": "finish", "protocol": "proto",
         "src ip": "src", "src port": "sport", "dst ip": "dst", "dst port": "dport",
         "icmp id": "icmp_id", "type": "type", "id sub/technique": "tech",
         "#attack messages": "msgs", "#attack instances": "inst"}

def proto_num(s):
    s = s.strip().upper()
    if s in PROTO:
        return PROTO[s]
    try:
        return int(float(s))
    except ValueError:
        return None

def port(s):
    s = s.strip()
    if not s:
        return 0
    return int(float(s))

def is_epoch(s):
    try:
        return float(s) > 1e9
    except ValueError:
        return False

class Flow:
    __slots__ = ("fid", "proto", "a", "b", "pa", "pb", "start", "finish", "type", "tech", "rev", "row")
    def key(self):
        return (self.a, self.b, self.pa, self.pb, self.proto)

def load(path, typeless_default="P"):
    """Return (flows, stats). stats: header, rows, bad, shifted, flows, paired, types{}, label_rule."""
    st = {"rows": 0, "bad": 0, "shifted": 0, "odd_type": 0, "label_rule": "csv-type"}
    with open(path, newline="", errors="replace", encoding="utf-8-sig") as f:
        rd = csv.reader(f)
        hdr = next(rd)
        norm = [re.sub(r"\s+", " ", h.strip().strip(",").strip()).lower() for h in hdr]
        st["header"] = "|".join(h.strip() for h in hdr[:3])
        col = {}
        for i, h in enumerate(norm):
            if h in CANON and CANON[h] not in col:
                col[CANON[h]] = i
        missing = [k for k in ("start", "finish", "proto", "src", "sport", "dst", "dport", "type") if k not in col]
        if missing:
            raise ValueError(f"{path}: missing columns {missing} in header {hdr}")
        rows = list(rd)
    flows, open_by_key = [], {}
    typed_rows = 0
    for r in rows:
        if not any(x.strip() for x in r):
            continue
        st["rows"] += 1
        # re-align on the first epoch-looking field
        off = 0
        if len(r) <= col["start"] or not is_epoch(r[col["start"]]):
            pos = next((i for i, x in enumerate(r) if is_epoch(x)), None)
            if pos is None:
                st["bad"] += 1; continue
            off = pos - col["start"]
            st["shifted"] += 1
        g = lambda k: (r[col[k] + off].strip() if 0 <= col[k] + off < len(r) else "")
        try:
            t0, t1 = float(g("start")), float(g("finish") or g("start"))
            pr = proto_num(g("proto"))
            src, dst = g("src"), g("dst")
            if pr is None or not IPRE.match(src) or not IPRE.match(dst):
                raise ValueError
            if pr in (1, 58):
                # ICMP ID is a number or a composite hex string ("0x..._0x..._0x0001"): keep it opaque
                pa, pb = (g("icmp_id") if "icmp_id" in col else ""), 0
            else:
                pa, pb = port(g("sport")), port(g("dport"))
        except (ValueError, IndexError):
            st["bad"] += 1; continue
        ty = g("type").upper()
        if ty and ty not in ("P", "C", "L"):
            st["odd_type"] += 1; ty = "?"
        if ty:
            typed_rows += 1
        key = (src, dst, pa, pb, pr)
        rkey = (dst, src, pa, pb, pr) if pr in (1, 58) else (dst, src, pb, pa, pr)
        # try to pair with an open flow in the other direction
        best = None
        for fl in open_by_key.get(rkey, ()):
            if fl.rev or not (t0 <= fl.finish + TOL and t1 >= fl.start - TOL):
                continue
            if ty and fl.type and ty != fl.type:
                continue
            if best is None or abs(fl.start - t0) < abs(best.start - t0):
                best = fl
        if best is not None:
            best.rev = True
            best.start, best.finish = min(best.start, t0), max(best.finish, t1)
            if not best.type and ty:
                best.type = ty
            continue
        fl = Flow()
        fl.fid, fl.proto, fl.a, fl.b, fl.pa, fl.pb = len(flows), pr, src, dst, pa, pb
        fl.start, fl.finish, fl.type, fl.tech, fl.rev, fl.row = t0, t1, ty, g("tech") if "tech" in col else "", False, st["rows"]
        flows.append(fl)
        open_by_key.setdefault(key, []).append(fl)
    if typed_rows == 0 and flows:
        st["label_rule"] = f"typeless->{typeless_default}"
        for fl in flows:
            fl.type = typeless_default
    for fl in flows:
        if not fl.type:
            fl.type = "U"
    st["flows"] = len(flows)
    st["paired"] = sum(1 for fl in flows if fl.rev)
    st["types"] = {t: sum(1 for fl in flows if fl.type == t) for t in ("P", "C", "L", "U", "?")}
    return flows, st

if __name__ == "__main__":
    # flows.py <csv>... : one aggregate line per file (no addresses)
    print("file\theader\trows\tbad\tshifted\todd_type\tflows\tpaired\tP\tC\tL\tU\tlabel_rule")
    for p in sys.argv[1:]:
        try:
            fl, s = load(p)
            t = s["types"]
            print("\t".join(map(str, [p.rsplit("/", 1)[-1], s["header"], s["rows"], s["bad"], s["shifted"], s["odd_type"],
                                       s["flows"], s["paired"], t["P"], t["C"], t["L"], t["U"] + t["?"], s["label_rule"]])))
        except Exception as e:
            print(f"{p.rsplit('/', 1)[-1]}\tERROR {e}")
