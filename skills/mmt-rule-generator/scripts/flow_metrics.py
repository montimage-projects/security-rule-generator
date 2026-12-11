#!/usr/bin/env python3
"""Score a rule run's alerts at flow level against a labelled flow CSV.

Usage:
  flow_metrics.py <alerts.csv> <flows.csv> [--rule <id>] [--benign <substr>]...
                                          [--ts-offset <hours>]

<alerts.csv> is an mmt-security verdict file as `test_rule.sh` / `mmt_sec_standalone -f`
writes it (`<proto>,0,"",<ts>,<prop_id>,"detected","<type>","<desc>",{...event JSON...}`).
<flows.csv> is a labelled flow export with CICFlowMeter columns: Src IP, Src Port,
Dst IP, Dst Port, Protocol, Timestamp, Label. A flow label counts as benign when it
contains "benign" or "normal" (case-insensitive) or one of the --benign substrings;
an empty label counts as benign.

Timestamps: alert event timestamps are absolute epochs from the pcap. Naive CSV
timestamps are read as UTC — never the host's local zone — so results do not
depend on TZ. For a dataset recorded in local time, --ts-offset <hours> is added
to naive (non-epoch) Timestamp cells only — epoch cells are already absolute and
never shifted (e.g. CIC-IDS2017 was captured in Atlantic Daylight Time, UTC-3:
pass `--ts-offset 3`; a dataset at UTC+2 takes `--ts-offset -2`).
Slashed dates are read day-first, the CICFlowMeter convention; a cell that could
also be month-first (day <= 12) prints one warning — use epoch or ISO
(YYYY-MM-DD) cells to stay unambiguous. CIC-IDS2017 times are also 12-hour with
no AM/PM marker, so an afternoon flow carries hour 1-7 (Matejek et al., TMLR
03/2025, app. A.3 adds 12 when hour < 8): a day-first cell that parses with
hour <= 8 prints one warning naming it. The value is never rewritten —
pre-correct the CSV when needed.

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
from datetime import UTC, datetime

BENIGN = ("benign", "normal")
PROTO = {"tcp": 6, "udp": 17, "icmp": 1}
# Day-first only (the CICFlowMeter convention) plus unambiguous ISO forms; a
# month-first format would silently re-read ambiguous cells — see the warning
# read_flows prints for them.
TS_FORMATS = (
    "%d/%m/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
)
SLASHED_DATE = re.compile(r"^\s*(\d{1,2})/(\d{1,2})/\d{4}\b")
SLASHED_HOUR = re.compile(r"^\s*\d{1,2}/\d{1,2}/\d{4}\s+(\d{1,2})\s*:")


def die(msg):
    print(f"Error: {msg}", file=sys.stderr)
    sys.exit(1)


def parse_ts(text, offset_h=0.0):
    """Epoch seconds from a timestamp cell, or None when it cannot be read.

    Naive date-times are read as UTC plus `offset_h` hours — never in the host's
    local zone — so the result does not depend on TZ."""
    s = str(text).strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        pass
    for fmt in TS_FORMATS:
        try:
            return (
                datetime.strptime(s, fmt).replace(tzinfo=UTC).timestamp()
                + offset_h * 3600
            )
        except ValueError:
            continue
    return None


def day_month_ambiguous(text):
    """True when a d/m/Y cell could also be read month-first (day <= 12).

    A cell like 05/20/2017 matches too: it fails the day-first parse anyway and
    the warning says why it was dropped."""
    m = SLASHED_DATE.match(str(text))
    return bool(m) and int(m.group(1)) <= 12


def clock12_ambiguous(text):
    """True when a d/m/Y cell's hour is <= 8 — possibly a PM hour written on a
    12-hour clock.

    CIC-IDS2017's CSV times are 12-hour with no AM/PM marker: afternoon flows
    carry hours 1-7 (Matejek et al., TMLR 03/2025, app. A.3 adds 12 when
    hour < 8). The cell may equally be an honest morning hour — the caller warns
    once, the value is never rewritten."""
    m = SLASHED_HOUR.match(str(text))
    return bool(m) and int(m.group(1)) <= 8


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
    ends = sorted(
        [(flow["src_ip"], flow["src_port"]), (flow["dst_ip"], flow["dst_port"])]
    )
    return (ends[0], ends[1], flow["proto"])


def read_flows(path, offset_h=0.0):
    """labelled flow rows from a CICFlowMeter-style CSV."""
    rows = []
    try:
        # Opened before the `with` so only open() failures read as "cannot read".
        f = open(path, newline="", encoding="utf-8-sig", errors="replace")  # noqa: SIM115
    except OSError as e:
        die(f"cannot read {path}: {e}")
    ambiguous, clock12 = None, None
    with f:
        for rec in csv.DictReader(f):
            try:
                if ambiguous is None and day_month_ambiguous(
                    rec.get("Timestamp") or ""
                ):
                    ambiguous = (rec.get("Timestamp") or "").strip()
                ts = parse_ts(rec.get("Timestamp") or "", offset_h)
                # Name only a cell that parsed: an unparseable one is never read,
                # so it cannot be read 12 h early.
                if (
                    clock12 is None
                    and ts is not None
                    and clock12_ambiguous(rec.get("Timestamp") or "")
                ):
                    clock12 = (rec.get("Timestamp") or "").strip()
                rows.append(
                    {
                        "src_ip": (
                            rec.get("Src IP") or rec.get("Source IP") or ""
                        ).strip(),
                        "dst_ip": (
                            rec.get("Dst IP") or rec.get("Destination IP") or ""
                        ).strip(),
                        "src_port": as_int(
                            rec.get("Src Port") or rec.get("Source Port") or 0
                        ),
                        "dst_port": as_int(
                            rec.get("Dst Port") or rec.get("Destination Port") or 0
                        ),
                        "proto": as_proto(rec.get("Protocol") or 0),
                        "ts": ts,
                        "label": (rec.get("Label") or "").strip(),
                    }
                )
            except AttributeError:
                die(f"cannot parse a flow row in {path}: {rec}")
    if not rows:
        die(
            f"no flow rows in {path} (expected CICFlowMeter columns: Src IP, Src Port, Dst IP, Dst Port, Protocol, Timestamp, Label)"
        )
    if ambiguous is not None:
        print(
            f"warning: Timestamp cells like '{ambiguous}' are ambiguous — read day-first "
            f"(the CICFlowMeter convention); epoch or ISO (YYYY-MM-DD) cells are unambiguous.",
            file=sys.stderr,
        )
    if clock12 is not None:
        print(
            f"warning: Timestamp cells like '{clock12}' have hour <= 8 — a 12-hour clock "
            f"with no AM/PM marker (CIC-IDS2017 writes afternoon hours as 1-7) reads them "
            f"12 h early; verify the dataset, the value is never rewritten.",
            file=sys.stderr,
        )
    return rows


def read_alerts(path, rule):
    """(rule_id, ts, events) per alert row.

    events is a list of {attr: value} dicts, or None when the line's JSON could
    not be parsed — the line is still counted (mapped to no flow, reported as an
    unmapped alert) instead of being silently dropped. The JSON is split at the
    last `,{` boundary that parses, so a description containing `{` stays valid.
    """
    alerts = []
    try:
        # Opened before the `with` so only open() failures read as "cannot read".
        f = open(path, encoding="utf-8", errors="replace")  # noqa: SIM115
    except OSError as e:
        die(f"cannot read {path}: {e}")
    with f:
        for line in f:
            line = line.strip()
            if not line or ",{" not in line:
                continue
            fields = line[: line.rfind(",{")].split(",")
            prop = (
                int(fields[4]) if len(fields) > 4 and fields[4].strip().isdigit() else 0
            )
            if rule is not None and prop and prop != rule:
                continue  # a readable property id, and not the one asked for
            ts = parse_ts(fields[3]) if len(fields) > 3 else None
            raw, pos = None, line.rfind(",{")
            while pos != -1:
                try:
                    cand = json.loads(line[pos + 1 :])
                except json.JSONDecodeError:
                    pos = line.rfind(",{", 0, pos)
                    continue
                if isinstance(cand, dict):
                    raw = cand
                    fields = line[:pos].split(",")
                    prop = (
                        int(fields[4])
                        if len(fields) > 4 and fields[4].strip().isdigit()
                        else 0
                    )
                    ts = parse_ts(fields[3]) if len(fields) > 3 else None
                    break
                pos = line.rfind(",{", 0, pos)
            if raw is None or len(fields) < 8 or not prop:
                alerts.append((prop, ts, None))
                continue
            try:
                events = []
                for name in sorted(raw):
                    ev = raw[name]
                    attrs = {
                        a[0]: a[1] for a in ev.get("attributes", []) if len(a) >= 2
                    }
                    events.append(attrs)
                    ts = parse_ts(ev.get("timestamp", ts)) or ts
            except (AttributeError, TypeError, IndexError):
                events = None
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
    dport = as_int(
        attrs.get("tcp.dest_port")
        or attrs.get("udp.dest_port")
        or attrs.get("tcp.dst_port")
        or attrs.get("udp.dst_port")
        or 0
    )
    return proto, attrs["ip.src"], sport, attrs["ip.dst"], dport


def event_matches(flow, c):
    """True when every constraint the event names holds in one direction of the flow."""
    proto, src, sport, dst, dport = c
    if proto and flow["proto"] and proto != flow["proto"]:
        return False
    for s_ip, s_pt, d_ip, d_pt in (
        (flow["src_ip"], flow["src_port"], flow["dst_ip"], flow["dst_port"]),
        (flow["dst_ip"], flow["dst_port"], flow["src_ip"], flow["src_port"]),
    ):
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
    honestly span several flows. A flow with no timestamp never wins that
    tie-break (its distance is infinite)."""
    _, ts, events = alert
    if events is None:
        return [], "unparseable line"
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
        dist = lambda i: (
            abs(flows[i]["ts"] - ts) if flows[i]["ts"] is not None else float("inf")
        )
        matched = {
            min(ids, key=dist) if len(ids) > 1 else ids[0] for ids in bykey.values()
        }
    return sorted(matched), None


def flow_desc(f):
    return (
        f"{f['label'] or '(no label)'} {f['src_ip']}:{f['src_port']} -> "
        f"{f['dst_ip']}:{f['dst_port']} proto {f['proto']}"
    )


def main(argv):
    positional, rule, benign_extra, ts_offset = [], None, [], 0.0
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-h", "--help"):
            print(__doc__)
            return 0
        if a in ("--rule", "--benign", "--ts-offset"):
            if i + 1 >= len(argv) or (
                a != "--ts-offset" and argv[i + 1].startswith("-")
            ):
                die(f"{a} needs a value")
            if a == "--rule":
                rule = as_int(argv[i + 1])
                if rule <= 0:
                    die(f"--rule needs a positive rule id, got '{argv[i + 1]}'")
            elif a == "--benign":
                benign_extra.append(argv[i + 1].lower())
            else:
                try:
                    ts_offset = float(argv[i + 1])
                except ValueError:
                    die(f"--ts-offset needs a number of hours, got '{argv[i + 1]}'")
            i += 2
        elif a.startswith("-"):
            die(f"unknown option '{a}'. Run 'flow_metrics.py --help' for usage.")
        else:
            positional.append(a)
            i += 1
    if len(positional) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(1)
    flows = read_flows(positional[1], ts_offset)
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
    print(
        f"alerts: {len(alerts)} — mapped to a flow: {len(alerts) - len(unmapped)}, "
        f"unmapped: {len(unmapped)}"
    )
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
            print(f"  - rule {prop or '?'} ts {ts}: {why}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
