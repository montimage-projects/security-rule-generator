#!/usr/bin/env python3
"""Check which protocols/attributes MMT-DPI exposes to mmt-security rules.

Reads the generated DPI header (default: <repo>/src/dpi/mmt_dpi.h), which lists
every protocol and attribute of the installed MMT-DPI.

Usage:
  dpi_lookup.py [--header PATH] check proto.att [proto.att ...]
  dpi_lookup.py [--header PATH] proto NAME          # list all attributes of a protocol
  dpi_lookup.py [--header PATH] search KEYWORD      # case-insensitive search in proto + attribute names

Exit codes: 0 = everything found, 2 = at least one protocol/attribute missing,
1 = usage or input error.
"""

import argparse
import difflib
import os
import re
import subprocess
import sys

PROTO_RE = re.compile(r'\{\.id\s*=\s*(\d+),\s*\.name\s*=\s*"([^"]+)"')
ATT_RE = re.compile(
    r'\{\s*\.gid\s*=\s*\d+,\s*\.id\s*=\s*(\d+),\s*\.data_type\s*=\s*(\w+)\s*,\s*\.name\s*=\s*"([^"]+)"'
)
# Pseudo-attributes handled by mmt-security itself, not by the DPI header.
META_NOTE = "meta.* attributes (meta.utime, meta.packet_len, meta.proto_hierarchy, ...) are provided by MMT-DPI's meta protocol"


def die(msg, code=1):
    print(f"Error: {msg}", file=sys.stderr)
    sys.exit(code)


def default_header():
    try:
        top = subprocess.run(
            [
                "git",
                "-C",
                os.path.dirname(os.path.abspath(__file__)),
                "rev-parse",
                "--show-toplevel",
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        top = os.getcwd()
    return os.path.join(top, "src", "dpi", "mmt_dpi.h")


def parse(header):
    if not os.path.isfile(header):
        die(
            f"DPI header not found: {header}. Run this from the mmt-security repo, or pass "
            "--header <repo>/src/dpi/mmt_dpi.h. Regenerate it with `make gen_dpi` "
            "(needs MMT-DPI installed in /opt/mmt/dpi)."
        )
    protos = {}
    current = None
    with open(header, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = PROTO_RE.search(line)
            if m:
                current = m.group(2)
                protos[current] = {"id": int(m.group(1)), "atts": {}}
                continue
            m = ATT_RE.search(line)
            if m and current:
                protos[current]["atts"][m.group(3)] = (int(m.group(1)), m.group(2))
    if not protos:
        die(
            f"no protocol found in {header}. The file format may have changed; open it and "
            "check that it contains lines like '{.id = 153, .name = \"http\", ...'."
        )
    with open(header, encoding="utf-8", errors="replace") as fh:
        first = fh.readline().strip()
    return protos, first


def cmd_check(protos, items):
    missing = 0
    for item in items:
        if "." not in item:
            die(f"'{item}' is not in proto.att form (example: http.uri).")
        proto, att = item.split(".", 1)
        p = protos.get(proto)
        if p is None:
            close = difflib.get_close_matches(proto, list(protos), n=8, cutoff=0.6)
            print(
                f"MISSING-PROTO  {item:40s} protocol '{proto}' unknown; similar: {close or 'none'}"
            )
            missing += 1
        elif att not in p["atts"]:
            close = difflib.get_close_matches(att, list(p["atts"]), n=8, cutoff=0.5)
            print(
                f"MISSING-ATT    {item:40s} protocol {proto} (id {p['id']}) has no '{att}'; similar: {close or 'none'}"
            )
            missing += 1
        else:
            aid, dtype = p["atts"][att]
            print(
                f"OK             {item:40s} proto_id={p['id']} att_id={aid} type={dtype}"
            )
    print(f"--\n{len(items) - missing}/{len(items)} found")
    return 2 if missing else 0


def cmd_proto(protos, name):
    p = protos.get(name)
    if p is None:
        close = difflib.get_close_matches(name, list(protos), n=10, cutoff=0.6)
        print(f"MISSING-PROTO  '{name}'; similar: {close or 'none'}")
        return 2
    print(f"{name} (proto_id={p['id']}, {len(p['atts'])} attributes)")
    for att, (aid, dtype) in sorted(p["atts"].items(), key=lambda x: x[1][0]):
        print(f"  {name}.{att:35s} att_id={aid:<5d} {dtype}")
    return 0


def cmd_search(protos, kw):
    kw = kw.lower()
    hits = 0
    for name, p in protos.items():
        if kw in name.lower():
            print(f"PROTO {name} (proto_id={p['id']}, {len(p['atts'])} attributes)")
            hits += 1
        for att, (aid, dtype) in p["atts"].items():
            if kw in att.lower():
                print(f"ATT   {name}.{att} ({dtype})")
                hits += 1
    print(f"--\n{hits} hit(s) for '{kw}'")
    return 0 if hits else 2


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--header",
        default=None,
        help="path to mmt_dpi.h (default: <repo holding this script>/src/dpi/mmt_dpi.h)",
    )
    ap.add_argument("command", choices=["check", "proto", "search"])
    ap.add_argument("args", nargs="+")
    a = ap.parse_args()
    protos, first = parse(a.header or default_header())
    print(f"# {first}")
    if a.command == "check":
        if any(x.startswith("meta.") for x in a.args):
            print(f"# note: {META_NOTE}")
        sys.exit(cmd_check(protos, a.args))
    if a.command == "proto":
        sys.exit(cmd_proto(protos, a.args[0]))
    sys.exit(cmd_search(protos, a.args[0]))


if __name__ == "__main__":
    main()
