#!/usr/bin/env python3
"""Extra synthetic (crafted) pcaps for rule 232 with the ocip plugin: variants beyond gen_pcaps.py's V1-V7.
Reuses gen_pcaps.py's builders (same addresses, framing and server reply). Usage: python3 gen_extra_pcaps.py <gen_pcaps.py dir> [outdir]
"""
import importlib.util, os, sys
src = sys.argv[1]
out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "pcaps")
sys.argv = [sys.argv[0], os.path.join(out, ".gen_pcaps_tmp")]   # gen_pcaps.py writes its own set there; removed below
spec = importlib.util.spec_from_file_location("g", os.path.join(src, "gen_pcaps.py"))
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
import shutil; shutil.rmtree(os.path.join(out, ".gen_pcaps_tmp"), ignore_errors=True)
from scapy.all import wrpcap
os.makedirs(out, exist_ok=True)
EXT = b'<!DOCTYPE BroadsoftDocument SYSTEM "http://203.0.113.50/oci.dtd">'
# V7b: UTF-16LE document, '<!DOCTYPE' cut at an odd byte inside the keyword (mid code unit)
u = g.u16
cut = u.index("<!DOCTYPE".encode("utf-16-le")) + 9
wrpcap(os.path.join(out, "attack_v7b_split_utf16.pcap"), g.flow(44001, [[u[:cut], u[cut:]]], [g.ERR]))
# V7c: '<!D' 'OCT' 'YPE ...' in three segments
v = g.oci(g.AUTH, doctype=EXT); a = v.index(b"<!D") + 3
wrpcap(os.path.join(out, "attack_v7c_split3.pcap"), g.flow(44002, [[v[:a], v[a:a + 3], v[a + 3:]]], [g.ERR]))
# V8: a benign message, then the XXE as the second message of the same connection
wrpcap(os.path.join(out, "attack_v8_second_message.pcap"), g.flow(44003, [g.oci(g.AUTH), v], [g.ERR, g.ERR]))
# V9: keyword in lower case (a lenient parser may accept it; the plugin counts any case)
w = g.oci(g.AUTH, doctype=EXT.replace(b"DOCTYPE", b"doctype"))
wrpcap(os.path.join(out, "attack_v9_lowercase.pcap"), g.flow(44004, [w], [g.ERR]))
print("wrote", sorted(f for f in os.listdir(out) if f.startswith("attack_v7b") or f.startswith("attack_v7c") or f.startswith("attack_v8") or f.startswith("attack_v9")))
# V10: one message cut right after the DOCTYPE declaration, the two client segments sent in reverse order
# (the half with the whole DOCTYPE arrives second, below the stream's next sequence number)
r = g.oci(g.AUTH, doctype=EXT); c = r.index(EXT) + len(EXT)
pk = g.flow(44005, [[r[:c], r[c:]]], [g.ERR])
i = [k for k, p in enumerate(pk) if p.haslayer("Raw") and p["TCP"].dport == 2208]
pk[i[0]], pk[i[1]] = pk[i[1]], pk[i[0]]
pk[i[0]].time, pk[i[1]].time = pk[i[1]].time, pk[i[0]].time
wrpcap(os.path.join(out, "attack_v10_reordered.pcap"), pk)
print("wrote attack_v10_reordered.pcap")
