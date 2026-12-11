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
  NOTE profile             no record, and the original has no whole, unfragmented TCP or UDP
                           segment: every frame read from the pcap/pcapng, on a link type cyberlab
                           rewrites (Ethernet, Linux cooked, raw IP), or else cyberlab's --log says
                           so; checksum-bad does not apply to this trace. A file that cannot be
                           read, has no frames or another link type is not judged: --log's reason
                           or FAIL
The same file ships in each generator skill (snort, suricata, mmt); keep the copies identical.
Exit: 0 a line was printed, 1 usage error.
"""

import argparse
import hashlib
import json
import os
import struct
import sys


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL, LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6 = (
    1,
    113,
    101,
    228,
    229,
)


def read_frames(path):
    """[(linktype, data, orig_len)] of a classic pcap or pcapng file; None when it is neither, or a
    block or record runs past the end of the file."""
    with open(path, "rb") as f:
        raw = f.read()
    if len(raw) < 24:
        return None
    if raw[:4] == b"\x0a\x0d\x0d\x0a":
        frames, links, off, e = [], [], 0, "<"
        while off + 12 <= len(raw):
            btype = struct.unpack(e + "I", raw[off : off + 4])[0]
            if btype == 0x0A0D0D0A:
                e = "<" if raw[off + 8 : off + 12] == b"\x4d\x3c\x2b\x1a" else ">"
                links = []
            n = struct.unpack(e + "I", raw[off + 4 : off + 8])[0]
            if n < 12 or off + n > len(raw):
                return None
            body = raw[off + 8 : off + n - 4]
            if btype == 1 and len(body) >= 8:
                links.append(struct.unpack(e + "H", body[:2])[0])
            elif btype == 6 and len(body) >= 20:
                iface, _, _, incl, orig = struct.unpack(e + "IIIII", body[:20])
                if iface >= len(links) or 20 + incl > len(body):
                    return None
                frames.append((links[iface], body[20 : 20 + incl], max(orig, incl)))
            elif btype == 3 and len(body) >= 4:
                orig = struct.unpack(e + "I", body[:4])[0]
                if not links:
                    return None
                frames.append(
                    (links[0], body[4 : 4 + orig], orig)
                )  # a simple packet block may be cut to the snap length
            off += n
        return frames if off == len(raw) else None
    for e in ("<", ">"):
        if struct.unpack(e + "I", raw[:4])[0] in (0xA1B2C3D4, 0xA1B23C4D):
            break
    else:
        return None
    linktype = struct.unpack(e + "I", raw[20:24])[0] & 0x0FFFFFFF
    frames, off = [], 24
    while off < len(raw):
        if off + 16 > len(raw):
            return None
        incl, orig = struct.unpack(e + "II", raw[off + 8 : off + 16])
        if off + 16 + incl > len(raw):
            return None
        frames.append((linktype, raw[off + 16 : off + 16 + incl], max(orig, incl)))
        off += 16 + incl
    return frames


def whole_l4(linktype, frame, orig_len):
    """True when the frame holds a whole, unfragmented TCP or UDP segment over IPv4/IPv6: what
    cyberlab's checksum-bad profile rewrites (same rules as its capture_profile.py)."""
    if len(frame) < orig_len:
        return False
    if linktype == LINKTYPE_ETHERNET:
        off, etype = (
            14,
            (struct.unpack("!H", frame[12:14])[0] if len(frame) >= 14 else 0),
        )
        while etype in (0x8100, 0x88A8) and len(frame) >= off + 4:
            etype = struct.unpack("!H", frame[off + 2 : off + 4])[0]
            off += 4
    elif linktype == LINKTYPE_LINUX_SLL:
        off, etype = (
            16,
            (struct.unpack("!H", frame[14:16])[0] if len(frame) >= 16 else 0),
        )
    elif linktype in (LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6):
        off, etype = 0, {4: 0x0800, 6: 0x86DD}.get(frame[0] >> 4 if frame else 0, 0)
    else:
        return False
    if etype == 0x0800 and len(frame) >= off + 20:
        ihl = (frame[off] & 0x0F) * 4
        total = struct.unpack("!H", frame[off + 2 : off + 4])[0]
        if (
            ihl < 20
            or struct.unpack("!H", frame[off + 6 : off + 8])[0] & 0x3FFF
            or off + total > len(frame)
            or total < ihl
        ):
            return False
        proto, seg = frame[off + 9], total - ihl
    elif etype == 0x86DD and len(frame) >= off + 40:
        plen = struct.unpack("!H", frame[off + 4 : off + 6])[0]
        if off + 40 + plen > len(frame):
            return False
        proto, seg = frame[off + 6], plen
    else:
        return False
    return (proto == 6 and seg >= 20) or (proto == 17 and seg >= 8)


SUPPORTED_LINKTYPES = (
    LINKTYPE_ETHERNET,
    LINKTYPE_LINUX_SLL,
    LINKTYPE_RAW,
    LINKTYPE_IPV4,
    LINKTYPE_IPV6,
)


def has_whole_l4(path):
    """True when a frame has a segment checksum-bad can rewrite, False when every frame was read, on
    link types cyberlab rewrites, and none has one; None (unknown) for an unreadable or corrupt file,
    no frames, or an unsupported link type, where cyberlab refuses the trace for another reason."""
    try:
        frames = read_frames(path)
    except (OSError, struct.error):
        return None
    if not frames or any(lt not in SUPPORTED_LINKTYPES for lt, _, _ in frames):
        return None
    return any(whole_l4(lt, data, orig) for lt, data, orig in frames)


def cyberlab_reason(log, profile, trace):
    """cyberlab's FAIL line for this profile and trace, else its first Error line, else ''."""
    if not log or not os.path.isfile(log):
        return ""
    with open(log, encoding="utf-8", errors="replace") as f:
        lines = [l.strip() for l in f]
    want = f"FAIL {profile} {trace}: "
    for l in lines:
        if l.startswith(want):
            return l[len(want) :]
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
        if "checksum-bad" in profile.split("+") and has_whole_l4(pcap) is False:
            return [
                f"NOTE profile   {tag}: not applicable, the trace has no whole, unfragmented TCP or UDP segment to rewrite"
            ]
        if "no whole TCP or UDP segment" in why:
            return [
                f"NOTE profile   {tag}: not applicable, cyberlab found no whole TCP or UDP segment to rewrite"
            ]
        if why:
            return [f"FAIL profile   {tag}: no {rel}; cyberlab profile said: {why}"]
        lab = os.path.dirname(lab_out)
        return [
            f"FAIL profile   {tag}: no {rel}; run 'cyberlab profile {lab} --set rule-test {trace}' (or pass --cyberlab DIR)"
        ]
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
        return bad(
            f"source sha256 {str(src.get('sha256'))[:12]} is not the original's {h[:12]} "
            f"(the trace changed after profiling); re-run 'cyberlab profile <lab> --set rule-test'"
        )
    if not str(src.get("verify", "")).startswith("PASS"):
        return bad(
            f"source verify is {src.get('verify')!r}, not PASS; run cyberlab verify, then profile again"
        )
    out = rec.get("output")
    if (
        not isinstance(out, str)
        or os.path.basename(out) != out
        or not out.startswith(stem + ".")
    ):
        return bad(f"{rel} names output {out!r}, not {stem}.pcap or {stem}.pcapng")
    path = os.path.join(pdir, out)
    if not os.path.isfile(path):
        return bad(f"{rel} names output {out}, which is missing")
    got = sha256(path)
    if rec.get("sha256") != got:
        return bad(
            f"output sha256 {got[:12]} is not the record's {str(rec.get('sha256'))[:12]} (profiled file changed)"
        )
    checks = rec.get("checks") if isinstance(rec.get("checks"), list) else []
    failed = [c for c in checks if str(c).startswith("FAIL")]
    if failed:
        return bad(f"cyberlab cross-check failed: {failed[0]}")
    changed = rec.get("changed") or {}
    what = (
        ", ".join(f"{v} {k}" for k, v in changed.items())
        if isinstance(changed, dict) and changed
        else "format only"
    )
    status = (
        f"PASS profile-provenance {tag}: {out}, {rec.get('frames', '?')} frames, {what}, sha256 {got[:12]} matches, "
        f"source sha256 {h[:12]} matches, source verify {src.get('verify')}"
    )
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
