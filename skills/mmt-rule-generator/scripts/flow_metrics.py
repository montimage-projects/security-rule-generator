#!/usr/bin/env python3
"""Score a rule run's alerts at flow level against a labelled flow CSV.

Usage:
  flow_metrics.py <alerts.csv> <flows.csv> [--rule <id>] [--benign <substr>]...

<alerts.csv> is an mmt-security verdict file as `test_rule.sh` / `mmt_sec_standalone -f`
writes it (`<proto>,0,"",<ts>,<prop_id>,"detected","<type>","<desc>",{...event JSON...}`).
<flows.csv> is a labelled flow export with CICFlowMeter columns: Src IP, Src Port,
Dst IP, Dst Port, Protocol, Timestamp, Label. A flow label counts as benign when it
contains "benign" or "normal" (case-insensitive) or one of the --benign substrings;
an empty label counts as benign.

An alert covers the union of the labelled flows each of its events matches, in
both directions: every attribute the event names (`ip.src`/`ip.dst`, the
`tcp.`/`udp.` ports, the protocol) must equal the flow's value in one consistent
direction; attributes the event does not name are wildcards (the alert JSON only
carries the attributes the rule uses). Several flows sharing one 5-tuple (a
re-established connection) are settled by the nearest timestamp. Alerts that map
to no labelled flow are counted separately as unmapped — never silently folded
into FP or dropped.

Prints flow-level TP, FP, FN, TN, precision, recall, F1 and the missed/false/
unmapped detail. Exit 0 on success, 1 on usage or file error.
"""
import csv
import json
import re
import sys
from datetime import datetime

BENIGN = ("benign", "normal")
PROTO = {"tcp": 6, "udp": 17, "icmp": 1}
TS_FORMATS = ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M",
              "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S")


def die(msg):
    print(f"Error: {msg}", file=sys.stderr)
    sys.exit(1)


def parse_ts(text):
    """Epoch seconds from a timestamp cell, or None when it cannot be read."""
    s = str(text).strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        pass
    for fmt in TS_FORMATS:
        try:
            return datetime.strptime(s, fmt).timestamp()
        except ValueError:
            continue
    return None


def as_int(text):
    try:
        return int(float(str(text).strip()))
    except (TypeError, ValueError):
        return 0


def as_proto(text):
    s = str(text).strip().lower()
    return PROTO.get(s, as_int(s))


def is_benign(label, extra):
    s = str(label).strip().lower()
    return s == "" or any(b in s for b in (*BENIGN, *extra))


def flow_key(flow):
    """Direction-free key: ((ip1, port1), (ip2, port2), proto) with endpoints sorted."""
    ends = sorted([(flow["src_ip"], flow["src_port"]), (flow["dst_ip"], flow["dst_port"])])
    return (ends[0], ends[1], flow["proto"])


def read_flows(path):
    """labelled flow rows from a CICFlowMeter-style CSV."""
    rows = []
    try:
        f = open(path, newline="", encoding="utf-8-sig", errors="replace")
    except OSError as e:
        die(f"cannot read {path}: {e}")
    with f:
        for rec in csv.DictReader(f):
            try:
                rows.append({
                    "src_ip": (rec.get("Src IP") or rec.get("Source IP") or "").strip(),
                    "dst_ip": (rec.get("Dst IP") or rec.get("Destination IP") or "").strip(),
                    "src_port": as_int(rec.get("Src Port") or rec.get("Source Port") or 0),
                    "dst_port": as_int(rec.get("Dst Port") or rec.get("Destination Port") or 0),
                    "proto": as_proto(rec.get("Protocol") or 0),
                    "ts": parse_ts(rec.get("Timestamp") or ""),
                    "label": (rec.get("Label") or "").strip(),
                })
            except AttributeError:
                die(f"cannot parse a flow row in {path}: {rec}")
    if not rows:
        die(f"no flow rows in {path} (expected CICFlowMeter columns: Src IP, Src Port, Dst IP, Dst Port, Protocol, Timestamp, Label)")
    return rows


def read_alerts(path, rule):
    """(rule_id, ts, events) per alert row; events = list of {attr: value} dicts."""
    alerts = []
    try:
        f = open(path, encoding="utf-8", errors="replace")
    except OSError as e:
        die(f"cannot read {path}: {e}")
    with f:
        for line in f:
            line = line.strip()
            if not line or "{" not in line:
                continue
            head, _, body = line.partition("{")
            fields = head.rstrip(",").split(",")
            if len(fields) < 8 or not fields[4].strip().isdigit():
                continue
            prop = int(fields[4])
            if rule is not None and prop != rule:
                continue
            try:
                raw = json.loads("{" + body)
            except json.JSONDecodeError:
                continue
            events, ts = [], parse_ts(fields[3])
            for name in sorted(raw):
                attrs = {a[0]: a[1] for a in raw[name].get("attributes", []) if len(a) >= 2}
                events.append(attrs)
                ts = parse_ts(raw[name].get("timestamp", ts)) or ts
            alerts.append((prop, ts, events))
    if not alerts and rule is not None:
        die(f"no alert of rule {rule} in {path}")
    return alerts


def event_constraints(attrs):
    """(proto, src, sport, dst, dport) an event's attributes constrain; 0/None = wildcard.

    The alert only carries the attributes the rule names, so a scan-chain event can
    hold a dest_port but no src_port: every named constraint must match, the rest
    are wildcards."""
    if not attrs.get("ip.src") or not attrs.get("ip.dst"):
        return None
    if any(a.startswith("tcp.") for a in attrs):
        proto = 6
    elif any(a.startswith("udp.") for a in attrs):
        proto = 17
    elif any(a.startswith("icmp.") for a in attrs):
        proto = 1
    else:
        proto = as_proto(attrs.get("ip.proto", 0))
    sport = as_int(attrs.get("tcp.src_port") or attrs.get("udp.src_port") or 0)
    dport = as_int(attrs.get("tcp.dest_port") or attrs.get("udp.dest_port") or
                   attrs.get("tcp.dst_port") or attrs.get("udp.dst_port") or 0)
    return proto, attrs["ip.src"], sport, attrs["ip.dst"], dport


def event_matches(flow, c):
    """True when every constraint the event names holds in one direction of the flow."""
    proto, src, sport, dst, dport = c
    if proto and flow["proto"] and proto != flow["proto"]:
        return False
    for s_ip, s_pt, d_ip, d_pt in ((flow["src_ip"], flow["src_port"], flow["dst_ip"], flow["dst_port"]),
                                   (flow["dst_ip"], flow["dst_port"], flow["src_ip"], flow["src_port"])):
        if src != s_ip or dst != d_ip:
            continue
        if sport and s_pt != sport:
            continue
        if dport and d_pt != dport:
            continue
        return True
    return False


def map_alert(alert, flows):
    """flow indices the alert covers: the union of its events' matches, both directions.

    Several flows matching the same 5-tuple (a re-established connection) are
    settled by the nearest timestamp; different flows stay — a chain alert can
    honestly span several flows."""
    _, ts, events = alert
    matched, saw_ips = set(), False
    for attrs in events:
        c = event_constraints(attrs)
        if c is None:
            continue
        saw_ips = True
        matched |= {i for i, f in enumerate(flows) if event_matches(f, c)}
    if not matched:
        return [], "no matching flow" if saw_ips else "no ip.src/ip.dst attribute"
    if ts is not None:
        bykey = {}
        for i in matched:
            bykey.setdefault(flow_key(flows[i]), []).append(i)
        matched = {min(ids, key=lambda i: abs((flows[i]["ts"] or ts) - ts)) if len(ids) > 1 else ids[0]
                   for ids in bykey.values()}
    return sorted(matched), None


def flow_desc(f):
    return (f'{f["label"] or "(no label)"} {f["src_ip"]}:{f["src_port"]} -> '
            f'{f["dst_ip"]}:{f["dst_port"]} proto {f["proto"]}')


def main(argv):
    positional, rule, benign_extra = [], None, []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-h", "--help"):
            print(__doc__)
            return 0
        if a in ("--rule", "--benign"):
            if i + 1 >= len(argv) or argv[i + 1].startswith("-"):
                die(f"{a} needs a value")
            if a == "--rule":
                rule = as_int(argv[i + 1])
                if rule <= 0:
                    die(f"--rule needs a positive rule id, got '{argv[i + 1]}'")
            else:
                benign_extra.append(argv[i + 1].lower())
            i += 2
        elif a.startswith("-"):
            die(f"unknown option '{a}'. Run 'flow_metrics.py --help' for usage.")
        else:
            positional.append(a)
            i += 1
    if len(positional) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(1)
    flows = read_flows(positional[1])
    alerts = read_alerts(positional[0], rule)
    for f in flows:
        f["benign"] = is_benign(f["label"], benign_extra)
        f["alerted"] = False
    unmapped = []
    for alert in alerts:
        mapped, why = map_alert(alert, flows)
        if not mapped:
            unmapped.append((alert, why))
        else:
            for i in mapped:
                flows[i]["alerted"] = True
    tp = sum(1 for f in flows if not f["benign"] and f["alerted"])
    fn = [f for f in flows if not f["benign"] and not f["alerted"]]
    fp = [f for f in flows if f["benign"] and f["alerted"]]
    tn = sum(1 for f in flows if f["benign"] and not f["alerted"])
    precision = tp / (tp + len(fp)) if tp + len(fp) else 0.0
    recall = tp / (tp + len(fn)) if tp + len(fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    atk = sum(1 for f in flows if not f["benign"])
    print(f"flows: {len(flows)} (attack {atk}, benign {len(flows) - atk})")
    print(f"alerts: {len(alerts)} — mapped to a flow: {len(alerts) - len(unmapped)}, "
          f"unmapped: {len(unmapped)}")
    print(f"TP: {tp}  FP: {len(fp)}  FN: {len(fn)}  TN: {tn}")
    print(f"precision: {precision:.3f}  recall: {recall:.3f}  F1: {f1:.3f}")
    if fn:
        print("missed attack flows (FN):")
        for f in fn:
            print(f"  - {flow_desc(f)}")
    if fp:
        print("false alerts (FP):")
        for f in fp:
            print(f"  - {flow_desc(f)}")
    if unmapped:
        print("unmapped alerts (counted separately, never silently):")
        for (prop, ts, events), why in unmapped:
            print(f"  - rule {prop} ts {ts}: {why}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
