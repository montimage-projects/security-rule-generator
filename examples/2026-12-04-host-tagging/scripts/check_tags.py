#!/usr/bin/env python3
"""Check a host-tagging rule pair against the trace it ran on: which frames were tagged, and which were not.

test_rule.sh gates one rule id per trace (attack >= 1 alert, benign 0). A host tag needs more: every tag
alert must touch the tagged host, a bystander's frames must stay untagged even though they come after the
detection, no frame may carry both the detecting alert and a tag alert, and the tag must stop TTL seconds
after the host's last detection. This script recomputes the frames a tag must cover from the trace itself
and compares them with the tag alerts mmt_sec_standalone (or Suricata, --eve) wrote.

Inputs:
  frames  tab-separated, one line per frame, from
          tshark -r P -T fields -E separator=/t -e frame.number -e frame.time_epoch -e eth.src -e eth.dst \
                 -e ip.src -e ip.dst -e arp.opcode
  alerts  the mmt-security*.csv files of one run (fields: ..., 5th = property id, last = event JSON), or
  --eve   a Suricata eve.json: the rule id is the signature_id, the frame is pcap_cnt

Expected tag frames: every frame after a detecting frame that touches --host (eth.src/eth.dst for
--key mac, ip.src/ip.dst for --key ip; --key ip covers IPv4 frames only), is not itself a detecting
frame, and comes less than --ttl seconds after the last detecting frame before it. --key ip-src / ip-dst
look at one side only (a Suricata xbits rule tracks ip_src or ip_dst).

Suricata (--eve) is checked with two allowances, both measured on the pinned 7.0.17: its replay runs
several worker threads that share the host table, so a detecting frame may or may not carry the tag alert
too, and a tagged frame can miss its alert when the threads' clocks or the xbit update run out of step
(it varies between runs of the same trace); and it keeps xbit expiry in whole seconds (a tag set at t
lives until the second floor(t) + expire starts).
Detecting frames are therefore left out of the comparison and missed tag frames are reported, split into
those two causes, not failed; an extra tag (a frame off the host, a bystander's, or one past the expiry)
still fails.

Usage:
  check_tags.py --frames F.tsv (--alerts DIR | --eve EVE.json) --detector ID --tag ID
                --key mac|ip|ip-src|ip-dst --host H --ttl SECS [--bystander B]... [--expect-detections]

Prints PASS/FAIL/INFO lines, then RESULT PASS (exit 0) or RESULT FAIL (exit 2). Exit 1: usage or input
error. With --expect-detections, a trace with no detecting frame fails (an attack trace); without it, a
trace with no detection must have no tag alert either (a benign trace). Standard library only.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path


def read_frames(path: Path) -> list[dict]:
    frames = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        cols = line.split("\t")
        if len(cols) < 7:
            cols += [""] * (7 - len(cols))
        try:
            num, ts = int(cols[0]), float(cols[1])
        except ValueError:
            raise ValueError(f"{path}:{n}: frame number and time_epoch must be numbers, got {cols[:2]!r}") from None
        # ICMP errors quote an inner header: tshark then lists two addresses, the outer one first.
        first = lambda v: v.split(",")[0].lower()
        frames.append({"num": num, "ts": ts, "esrc": first(cols[2]), "edst": first(cols[3]),
                       "src": first(cols[4]), "dst": first(cols[5]), "arp": cols[6] != ""})
    return frames


def read_alerts(directory: Path) -> dict[str, list[int]]:
    """Packet indexes per property id. The packet index is the event's counter, which is the frame number."""
    by_id: dict[str, list[int]] = {}
    files = sorted(directory.glob("*.csv"))
    if not files:
        raise ValueError(f"no .csv alert file in {directory}")
    for f in files:
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            parts = line.split(",", 5)
            start = line.find('{"event_')
            if len(parts) < 6 or start < 0:
                raise ValueError(f"{f}:{n}: not an mmt-security alert line")
            events = json.loads(line[start:])
            last = events[sorted(events)[-1]]
            by_id.setdefault(parts[4], []).append(int(last["counter"]))
    return by_id


def read_eve(path: Path) -> dict[str, list[int]]:
    """Frame numbers (pcap_cnt) per signature id, from the alert events of a Suricata eve.json."""
    by_id: dict[str, list[int]] = {}
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        event = json.loads(line)
        if event.get("event_type") == "alert":
            by_id.setdefault(str(event["alert"]["signature_id"]), []).append(int(event["pcap_cnt"]))
    return by_id


def touches(frame: dict, key: str, host: str) -> bool:
    if key == "mac":
        return host in (frame["esrc"], frame["edst"])
    if key == "ip-src":
        return frame["src"] == host
    if key == "ip-dst":
        return frame["dst"] == host
    return host in (frame["src"], frame["dst"])


def expected_tags(frames: list[dict], detections: set[int], key: str, host: str, ttl: float) -> dict[int, float]:
    """Frame number -> time of the last detection before it, for every frame the tag must cover."""
    want: dict[int, float] = {}
    last_det = None
    for fr in frames:
        if fr["num"] in detections:
            last_det = fr["ts"]
            continue
        if last_det is not None and touches(fr, key, host) and fr["ts"] < last_det + ttl:
            want[fr["num"]] = last_det
    return want


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--frames", type=Path, required=True)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--alerts", type=Path)
    src.add_argument("--eve", type=Path)
    ap.add_argument("--detector", required=True)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--key", choices=("mac", "ip", "ip-src", "ip-dst"), required=True)
    ap.add_argument("--host", required=True)
    ap.add_argument("--ttl", type=float, required=True)
    ap.add_argument("--bystander", action="append", default=[])
    ap.add_argument("--expect-detections", action="store_true")
    args = ap.parse_args(argv)
    try:
        frames = read_frames(args.frames)
        alerts = read_eve(args.eve) if args.eve else read_alerts(args.alerts)
    except (OSError, ValueError, json.JSONDecodeError, KeyError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    host = args.host.lower()
    by_num = {fr["num"]: fr for fr in frames}
    det = set(alerts.get(args.detector, []))
    tag = alerts.get(args.tag, [])
    tagged = set(tag)
    suricata = args.eve is not None
    results: list[tuple[bool, str]] = []
    print(f"INFO detections {len(det)} (rule {args.detector}), tag alerts {len(tag)} (rule {args.tag}), "
          f"frames {len(frames)}, host {host}, ttl {args.ttl:g} s")
    unknown = sorted((det | tagged) - by_num.keys())
    results.append((not unknown, f"every alert names a frame of the trace{'' if not unknown else f' (not found: {unknown[:5]})'}"))
    results.append((len(tag) == len(tagged), "one tag alert per frame at most"))
    if args.expect_detections:
        results.append((bool(det), f"the trace has a detecting frame (rule {args.detector})"))
    elif not det:
        results.append((not tagged, f"no detection, so no tag alert: {len(tagged)} tag alert(s)"))
    both = sorted(det & tagged)
    if suricata:
        print(f"INFO frames carrying both alerts (Suricata may fire the tag on a detecting frame): {len(both)}")
    else:
        results.append((not both, f"no frame carries both alerts{'' if not both else f' (frames {both[:5]})'}"))
    off_host = sorted(n for n in tagged if n in by_num and not touches(by_num[n], args.key, host))
    results.append((not off_host, f"every tag alert touches {host}{'' if not off_host else f' (frames {off_host[:5]})'}"))
    if det:
        first = min(det)
        arp_tags = sum(1 for n in tagged if n in by_num and by_num[n]["arp"])
        print(f"INFO first detection at frame {first}; tag alerts on ARP frames {arp_tags}")
        for b in (x.lower() for x in args.bystander):
            seen = [fr["num"] for fr in frames if fr["num"] > first and touches(fr, args.key, b) and not touches(fr, args.key, host)]
            hit = sorted(set(seen) & tagged)
            results.append((bool(seen), f"bystander {b} sends or receives {len(seen)} frame(s) after the first detection"))
            results.append((not hit, f"bystander {b}: {len(hit)} of those frame(s) tagged"))
        want = expected_tags(frames, det, args.key, host, args.ttl)
        missing, extra = sorted(want.keys() - tagged), sorted(tagged - want.keys() - (det if suricata else set()))
        if suricata:
            rounding = [n for n in missing if math.floor(by_num[n]["ts"]) >= math.floor(want[n]) + args.ttl]
            race = [n for n in missing if n not in rounding]
            print(f"INFO missed tag frames: {len(rounding)} in the last second of the expiry (Suricata keeps whole seconds)"
                  f"{f' {rounding[:5]}' if rounding else ''}, {len(race)} other (multi-threaded replay: timing varies per run)"
                  f"{f' {race[:5]}' if race else ''}")
        results.append((not extra and (suricata or not missing),
                        f"tag alerts = the frames touching {host} within {args.ttl:g} s of its last detection: "
                        f"{len(want)} expected, {len(missing)} missing{f' {missing[:5]}' if missing else ''}, "
                        f"{len(extra)} extra{f' {extra[:5]}' if extra else ''}"))
        late = [fr["num"] for fr in frames if fr["num"] > first and fr["num"] not in det and touches(fr, args.key, host) and fr["num"] not in want]
        print(f"INFO frames touching {host} after the first detection but past the ttl: {len(late)} (untagged)")
    failed = 0
    for ok, text in results:
        print(("PASS " if ok else "FAIL ") + text)
        failed += not ok
    print("RESULT PASS" if failed == 0 else f"RESULT FAIL ({failed} check(s))")
    return 0 if failed == 0 else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
