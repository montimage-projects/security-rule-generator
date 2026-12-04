#!/usr/bin/env python3
"""Find and check one cyberlab capture-profile trace for test_rule.sh (stdlib only).

Usage:
  rule_profiles.py check --profile P --pcap <lab>/out/<trace>.pcap [--log FILE]

A profiled trace is <lab>/out/profiles/<P>/<stem>.pcap or .pcapng, written by
'cyberlab profile <lab> --set rule-test' with its record <stem>.profile.json beside it.
Prints one "PASS|FAIL|NOTE <check> <detail>" line, then "PATH <profiled trace>" when the
record checks out:
  PASS profile-provenance  the record names profile P and the source trace, its source sha256
                           is the original pcap's, its sha256 is the profiled file's, the source
                           passed cyberlab verify and no cross-check of cyberlab failed
  FAIL profile-provenance  one of those does not hold
  FAIL profile             no record (run 'cyberlab profile <lab> --set rule-test'); with --log
                           (that command's output), cyberlab's own reason for the trace
  NOTE profile             cyberlab found no whole TCP or UDP segment to rewrite: checksum-bad
                           does not apply to this trace
The same file ships in each generator skill (snort, suricata, mmt); keep the copies identical.
Exit: 0 a line was printed, 1 usage error.
"""
import argparse
import hashlib
import json
import os
import sys


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def cyberlab_reason(log, profile, trace):
    """cyberlab's FAIL line for this profile and trace, else its first Error line, else ''."""
    if not log or not os.path.isfile(log):
        return ""
    with open(log, encoding="utf-8", errors="replace") as f:
        lines = [l.strip() for l in f]
    want = f"FAIL {profile} {trace}: "
    for l in lines:
        if l.startswith(want):
            return l[len(want):]
    return next((l for l in lines if l.startswith("Error: ")), "")


def check(profile, pcap, log):
    trace = os.path.basename(pcap)
    stem = trace.removesuffix(".pcap")
    lab_out = os.path.dirname(os.path.abspath(pcap))
    pdir = os.path.join(lab_out, "profiles", profile)
    rel = f"out/profiles/{profile}/{stem}.profile.json"
    side = os.path.join(pdir, stem + ".profile.json")
    tag = f"{profile} {trace}"
    if not os.path.isfile(side):
        why = cyberlab_reason(log, profile, trace)
        if "no whole TCP or UDP segment" in why:
            return [f"NOTE profile   {tag}: not applicable, cyberlab found no whole TCP or UDP segment to rewrite"]
        if why:
            return [f"FAIL profile   {tag}: no {rel}; cyberlab profile said: {why}"]
        lab = os.path.dirname(lab_out)
        return [f"FAIL profile   {tag}: no {rel}; run 'cyberlab profile {lab} --set rule-test {trace}' (or pass --cyberlab DIR)"]
    bad = lambda why: [f"FAIL profile-provenance {tag}: {why}"]
    try:
        with open(side, encoding="utf-8") as f:
            rec = json.load(f)
    except (OSError, ValueError) as e:
        return bad(f"{rel} is not valid JSON ({e})")
    if not isinstance(rec, dict):
        return bad(f"{rel} is not a JSON object")
    if rec.get("profile") != profile:
        return bad(f"{rel} is for profile {rec.get('profile')!r}, not {profile!r}")
    src = rec.get("source") if isinstance(rec.get("source"), dict) else {}
    if src.get("trace") != trace:
        return bad(f"{rel} profiles {src.get('trace')!r}, not {trace!r}")
    h = sha256(pcap)
    if src.get("sha256") != h:
        return bad(f"source sha256 {str(src.get('sha256'))[:12]} is not the original's {h[:12]} "
                   f"(the trace changed after profiling); re-run 'cyberlab profile <lab> --set rule-test'")
    if not str(src.get("verify", "")).startswith("PASS"):
        return bad(f"source verify is {src.get('verify')!r}, not PASS; run cyberlab verify, then profile again")
    out = rec.get("output")
    if not isinstance(out, str) or os.path.basename(out) != out or not out.startswith(stem + "."):
        return bad(f"{rel} names output {out!r}, not {stem}.pcap or {stem}.pcapng")
    path = os.path.join(pdir, out)
    if not os.path.isfile(path):
        return bad(f"{rel} names output {out}, which is missing")
    got = sha256(path)
    if rec.get("sha256") != got:
        return bad(f"output sha256 {got[:12]} is not the record's {str(rec.get('sha256'))[:12]} (profiled file changed)")
    checks = rec.get("checks") if isinstance(rec.get("checks"), list) else []
    failed = [c for c in checks if str(c).startswith("FAIL")]
    if failed:
        return bad(f"cyberlab cross-check failed: {failed[0]}")
    changed = rec.get("changed") or {}
    what = ", ".join(f"{v} {k}" for k, v in changed.items()) if isinstance(changed, dict) and changed else "format only"
    status = (f"PASS profile-provenance {tag}: {out}, {rec.get('frames', '?')} frames, {what}, sha256 {got[:12]} matches, "
              f"source sha256 {h[:12]} matches, source verify {src.get('verify')}")
    return [status, f"PATH {os.path.abspath(path)}"]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="find and check one profiled trace")
    c.add_argument("--profile", required=True)
    c.add_argument("--pcap", required=True)
    c.add_argument("--log", default="")
    a = ap.parse_args(argv)
    if not os.path.isfile(a.pcap):
        print(f"Error: pcap not found: {a.pcap}", file=sys.stderr)
        return 1
    if not a.profile or "/" in a.profile or a.profile.startswith("."):
        print(f"Error: '{a.profile}' is not a profile name", file=sys.stderr)
        return 1
    print("\n".join(check(a.profile, a.pcap, a.log)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
