#!/usr/bin/env python3
"""Parse a Snort 3 rule and map each part to mmt-security (MAPPED / APPROX / GAP).

Usage:
  python3 -I snort_parse.py '<rule text>'                 # one rule, JSON on stdout
  python3 -I snort_parse.py --file rules.rules [--sid N]  # a rule file (or '-' for stdin)
  python3 -I snort_parse.py --file r.rules --sid N --format xml --id 300 > draft.xml
  Options: --var NAME=VALUE (repeatable) resolves $NAME in addresses/ports; unresolved
  variables are taken as 'any' and listed under "assumptions".

JSON: {"rules": [{sid, rev, msg, action, proto, src, dst, direction, contents, mapping,
assumptions, summary}]}. Each mapping row: keyword, value, verdict (MAPPED | APPROX | GAP),
mmt (the mmt-security target), cap (none | PARTIAL | BLOCKED: the best status a rule
using it can reach) and reason. summary.status_cap is the lowest cap of the rule.

--format xml prints a draft rules/<id>.<name>.xml for exactly one rule: property
description = msg, a header comment with sid/rev/classtype/reference and the original
rule, one event with every MAPPED/APPROX condition, em_ helpers for content matches, and
TODO markers where a hand-written em_ helper is still needed.

Snort 3 syntax only: service rules (alert http (...)), sticky buffers before their content
(http_uri; content:"x"), content modifiers inside the content option (content:"x",nocase,depth 4),
http_header:field <name>. Snort 2 syntax (uricontent, standalone nocase;/depth:) exits 2 with a
pointer to scripts/to_snort3.sh (snort2lua in the pinned Snort container).

The lexing, port/range expressions and XML drafting (escaping of untrusted rule text) are copied
from suricata-to-mmt-rule/scripts/suricata_parse.py (PR #13, commit 40f32ce: escaping, bsize, ICMP fixes); keep
security fixes in sync.

Standard library only. Exit: 0 ok, 1 usage error, 2 parse error (no rule, bad syntax).
"""

import argparse
import json
import re
import sys

MAPPED, APPROX, GAP = "MAPPED", "APPROX", "GAP"
CAP_ORDER = {"none": 0, "PARTIAL": 1, "BLOCKED": 2}

# Snort 3 buffer -> (mmt attribute, verdict, cap, note). "payload" = <l4>.p_payload.
BUFFERS = {
    "pkt_data": (
        "payload",
        MAPPED,
        "none",
        "per-packet payload; Snort may match the reassembled stream",
    ),
    "raw_data": ("payload", MAPPED, "none", "raw packet payload on both sides"),
    "http_uri": (
        "http.uri",
        MAPPED,
        "none",
        "MMT gives the raw URI; Snort normalises it (percent-decoding, ../)",
    ),
    "http_raw_uri": ("http.uri", MAPPED, "none", "raw URI on both sides"),
    "http_method": ("http.method", MAPPED, "none", ""),
    "http_cookie": ("http.cookie", MAPPED, "none", ""),
    "http_raw_cookie": ("http.cookie", MAPPED, "none", ""),
    "http_client_body": (
        "http.data",
        APPROX,
        "PARTIAL",
        "http.data is missed when headers and body are in separate segments",
    ),
    "http_header": (
        "payload",
        APPROX,
        "PARTIAL",
        "no all-headers attribute in MMT: scan the request packet payload",
    ),
    "http_raw_header": (
        "payload",
        APPROX,
        "PARTIAL",
        "no all-headers attribute in MMT: scan the request packet payload",
    ),
    # http_header:field <name> / http_raw_header:field <name> (field names are case-insensitive)
    "http_header.user-agent": (
        "http.user_agent",
        MAPPED,
        "none",
        "the User-Agent header value",
    ),
    "http_header.host": ("http.host", MAPPED, "none", "the Host header value"),
    "http_header.cookie": ("http.cookie", MAPPED, "none", "the Cookie header value"),
    "http_header.referer": ("http.referer", MAPPED, "none", "the Referer header value"),
    "http_header.content-type": (
        "http.content_type",
        MAPPED,
        "none",
        "the Content-Type header value",
    ),
    "http_header.server": ("http.server", MAPPED, "none", "the Server header value"),
}
# Snort 3 buffers with no MMT-DPI attribute
GAP_BUFFERS = {
    "file_data",
    "js_data",
    "vba_data",
    "http_stat_code",
    "http_stat_msg",
    "http_version",
    "http_true_ip",
    "http_param",
    "http_raw_body",
    "http_raw_request",
    "http_raw_status",
    "http_trailer",
    "http_raw_trailer",
    "dce_stub_data",
    "sip_header",
    "sip_body",
    "ber_data",
    "dnp3_data",
    "modbus_data",
    "cip_data",
    "s7commplus_data",
    "mms_data",
    "gtp_info",
    "script_data",
    "ssl_state",
    "ssl_version",
    "http2_frame_data",
    "http2_frame_header",
    "s7commplus_content",
    "iec104_apci_type",
    "dnp3_ind",
    "dnp3_obj",
    "dnp3_func",
}
SNORT2_ONLY = {
    "uricontent",
    "urilen",
    "nocase",
    "depth",
    "offset",
    "distance",
    "within",
    "rawbytes",
    "fast_pattern",
    "http_encode",
    "threshold",
    "fast_pattern_only",
}
CONTENT_MODS = {
    "nocase",
    "depth",
    "offset",
    "distance",
    "within",
    "fast_pattern",
    "fast_pattern_offset",
    "fast_pattern_length",
}
META = {
    "msg",
    "sid",
    "rev",
    "gid",
    "classtype",
    "reference",
    "metadata",
    "priority",
    "rem",
    "target",
}
APP_PROTOS = {
    "http": ("http", "tcp"),
    "ssl": ("ssl", "tcp"),
    "dns": ("dns", "udp"),
    "ftp": ("ftp", "tcp"),
    "smtp": ("smtp", "tcp"),
}
L4 = {"tcp": "tcp", "udp": "udp", "icmp": "icmp", "ip": None, "pkthdr": None}
TCP_FLAG_BITS = {
    "F": 1,
    "S": 2,
    "R": 4,
    "P": 8,
    "A": 16,
    "U": 32,
    "E": 64,
    "C": 128,
    "1": 128,
    "2": 64,
}
TCP_FLAG_ATTR = {
    "F": "fin",
    "S": "syn",
    "R": "rst",
    "P": "psh",
    "A": "ack",
    "U": "urg",
    "E": "ece",
    "C": "cwr",
    "1": "cwr",
    "2": "ece",
}


class ParseError(Exception):
    pass


def usage_error(msg):
    print(f"Error: {msg}. Run 'snort_parse.py --help' for usage.", file=sys.stderr)
    sys.exit(1)


# ---------------------------------------------------------------- lexing
def split_header(header):
    """Split the rule header on spaces, keeping [..] groups together."""
    toks, cur, depth = [], "", 0
    for ch in header.strip():
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch.isspace() and depth == 0:
            if cur:
                toks.append(cur)
            cur = ""
        else:
            cur += ch
    if cur:
        toks.append(cur)
    if depth != 0:
        raise ParseError("unbalanced [ ] in the rule header")
    return toks


def split_options(body):
    """Split the option body on unescaped ';' outside quotes -> [(name, raw value or None)]."""
    opts, cur, inq, esc = [], "", False, False
    for ch in body:
        if esc:
            cur += "\\" + ch
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == '"':
            inq = not inq
            cur += ch
        elif ch == ";" and not inq:
            if cur.strip():
                opts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if inq:
        raise ParseError("unterminated quoted string in the options")
    if cur.strip():
        raise ParseError(f"option '{cur.strip()}' is not terminated by ';'")
    out = []
    for o in opts:
        name, sep, val = o.partition(":")
        out.append((name.strip(), val.strip() if sep else None))
    return out


def unquote(val):
    """Strip quotes and rule escapes (\\" \\; \\\\) from an option value."""
    v = val.strip()
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        v = v[1:-1]
    return re.sub(r"\\(.)", r"\1", v)


SNORT2_HINT = (
    "Snort 2 syntax: convert the rule to Snort 3 first with scripts/to_snort3.sh "
    "(snort2lua in the pinned Snort container), then parse the converted rule"
)


def split_content(val):
    """Snort 3 'content:[!]"x",nocase,depth 4' -> ('[!]"x"', ['nocase', 'depth 4'])."""
    m = re.match(r'^\s*(!?)\s*("(?:[^"\\]|\\.)*")\s*(?:,(.*))?$', val, re.DOTALL)
    if not m:
        raise ParseError(
            f"content value {val!r} is not a quoted string with optional ,modifiers"
        )
    mods = [x.strip() for x in (m.group(3) or "").split(",") if x.strip()]
    return m.group(1) + m.group(2), mods


def content_bytes(raw):
    """'"a|0d 0a|b"' (escapes kept) -> bytes, decoding |hex| segments."""
    v = raw.strip()
    if not (len(v) >= 2 and v[0] == '"' and v[-1] == '"'):
        raise ParseError(f"content value {raw!r} is not a quoted string")
    v = v[1:-1]
    out, i, inhex = bytearray(), 0, False
    while i < len(v):
        ch = v[i]
        if ch == "\\" and i + 1 < len(v) and not inhex:
            out += v[i + 1].encode("latin-1")
            i += 2
            continue
        if ch == "|":
            inhex = not inhex
            i += 1
            continue
        if inhex:
            m = re.match(r"\s*([0-9A-Fa-f]{2})", v[i:])
            if not m:
                if v[i].isspace():
                    i += 1
                    continue
                raise ParseError(f"bad hex byte in content {raw!r}")
            out.append(int(m.group(1), 16))
            i += m.end()
            continue
        out += ch.encode("latin-1")
        i += 1
    if inhex:
        raise ParseError(f"unterminated |hex| block in content {raw!r}")
    if not out:
        raise ParseError("empty content")
    return bytes(out)


# ---------------------------------------------------------------- mapping
class Rule:
    def __init__(self, text, variables, snort3=False):
        self.text = text.strip()
        self.snort3 = snort3
        self.vars = variables
        self.mapping, self.assumptions, self.contents, self.conds = [], [], [], []
        self.todo = []
        self.meta = {"reference": []}
        self.parse()

    def row(self, keyword, value, verdict, mmt, reason, cap=None):
        if cap is None:
            cap = {"MAPPED": "none", "APPROX": "none", "GAP": "BLOCKED"}[verdict]
        self.mapping.append(
            {
                "keyword": keyword,
                "value": value,
                "verdict": verdict,
                "mmt": mmt,
                "cap": cap,
                "reason": reason,
            }
        )

    def resolve(self, value, kind):
        """Resolve $VARS; unresolved -> 'any' with an assumption."""

        def sub(m):
            name = m.group(1)
            if name in self.vars:
                return self.vars[name]
            self.assumptions.append(
                f"${name} taken as any ({kind}); pass --var {name}=<value> to bind it"
            )
            return "any"

        return re.sub(r"\$([A-Za-z_][A-Za-z0-9_]*)", sub, value)

    def parse(self):
        m = re.match(r"^\s*([A-Za-z]+)\s*(.*?)\s*\((.*)\)\s*$", self.text, re.DOTALL)
        if not m:
            raise ParseError("not a rule: expected '<action> [<header>] (<options>)'")
        self.action = m.group(1)
        hdr = split_header(m.group(2))
        self.options = split_options(m.group(3))
        self.service_rule = len(hdr) <= 1
        if (
            len(hdr) == 0
        ):  # alert ( ... service:http; ): protocol from the service option
            svc = [v for n, v in self.options if n == "service" and v]
            first = svc[0].split(",")[0].strip().lower() if svc else ""
            hdr = [first if first in APP_PROTOS else "ip"]
        if len(hdr) == 1:  # Snort 3 service rule: alert http ( ... )
            hdr = [hdr[0], "any", "any", "->", "any", "any"]
        if len(hdr) != 6:
            raise ParseError(
                f"header has {len(hdr)} fields, expected 6 (<proto> <src> <sport> <dir> <dst> <dport>) "
                "or 1 (service rule: <proto>)"
            )
        self.proto, self.src, self.sport, self.direction, self.dst, self.dport = hdr
        if self.direction not in ("->", "<>"):
            raise ParseError(f"direction {self.direction!r} is not -> or <>")
        self.map_header()
        self.map_options()

    # header ------------------------------------------------------------
    def map_header(self):
        if self.action == "alert":
            self.row(
                "action",
                "alert",
                MAPPED,
                'type_property="ATTACK"',
                "alert -> ATTACK verdict",
            )
        else:
            self.row(
                "action",
                self.action,
                GAP,
                "-",
                "only 'alert' maps; mmt-security does not block, drop, reject, rewrite or pass",
            )
        p = self.proto.lower()
        if p in L4:
            self.l4 = L4[p] or "tcp"
            self.row(
                "proto",
                p,
                MAPPED,
                f"{p}.* attributes" if L4[p] else "ip.*",
                "an event is evaluated only on packets carrying the attributes it names",
            )
        elif p in APP_PROTOS:
            dissector, self.l4 = APP_PROTOS[p]
            self.row(
                "proto",
                p,
                MAPPED,
                f"{dissector}.* (MMT-DPI dissector)",
                "app-layer protocol: MMT-DPI must classify the flow; confirm with dpi_lookup.py and probe_attrs.sh",
            )
        else:
            self.l4 = "tcp"
            self.row(
                "proto",
                p,
                GAP,
                "-",
                f"no MMT-DPI dissector mapping for app-layer protocol '{p}'",
            )
        for side, addr in (("src", self.src), ("dst", self.dst)):
            self.map_addr(side, addr)
        for side, port in (("src", self.sport), ("dst", self.dport)):
            self.map_port(side, port)
        if self.direction == "<>":
            self.row(
                "direction",
                "<>",
                APPROX,
                "both orders of the address/port conditions",
                "bidirectional: the draft keeps the -> order; add the swapped order with ||",
                cap="PARTIAL",
            )
            self.todo.append("direction <>: add the swapped address/port order with ||")
        else:
            self.row("direction", "->", MAPPED, "src/dst attribute order", "")

    def map_addr(self, side, addr):
        val = self.resolve(addr, f"{side} address")
        attr = "ip.src" if side == "src" else "ip.dst"
        if val in ("any", "[any]"):
            self.row(
                f"{side}_addr",
                addr,
                MAPPED if addr == "any" else APPROX,
                "(no condition)",
                "any address"
                if addr == "any"
                else "variable resolved to any: no address condition",
            )
        elif val.startswith("!") and val[1:] in ("any", "$ANY"):
            self.row(f"{side}_addr", addr, GAP, "-", "negated any never matches")
        else:
            self.row(
                f"{side}_addr",
                addr,
                APPROX,
                f"em_ helper on {attr}",
                f"IP/CIDR {val}: write an em_ helper comparing the 4-byte {attr} (see rules/39.tor.ip.xml)",
                cap="PARTIAL",
            )
            self.todo.append(f"{side} address {val}: em_ helper on {attr}")

    def map_port(self, side, port):
        val = self.resolve(port, f"{side} port")
        if self.l4 not in ("tcp", "udp"):
            if val != "any":
                self.row(f"{side}_port", port, GAP, "-", f"ports on {self.proto}")
            else:
                self.row(f"{side}_port", port, MAPPED, "(no condition)", "")
            return
        attr = f"{self.l4}.{'src_port' if side == 'src' else 'dest_port'}"
        if val == "any":
            self.row(
                f"{side}_port",
                port,
                MAPPED if port == "any" else APPROX,
                "(no condition)",
                "any port"
                if port == "any"
                else "variable resolved to any: no port condition",
            )
            return
        try:
            cond = port_expr(attr, val)
        except ValueError as e:
            self.row(f"{side}_port", port, GAP, "-", str(e))
            return
        self.conds.append(cond)
        if self.tcp_only():
            self.row(
                f"{side}_port",
                port,
                APPROX,
                cond,
                f"'{self.proto}' rule: the draft checks the TCP port only",
                cap="PARTIAL",
            )
            self.todo.append(
                f"{side} port {val} on an '{self.proto}' rule: the draft covers TCP only; "
                "add a UDP variant"
            )
            return
        self.row(f"{side}_port", port, MAPPED, cond, "")

    # options -----------------------------------------------------------
    def map_options(self):
        buf, last = "pkt_data", None
        opts = self.options
        uses = (
            "content",
            "pcre",
            "regex",
            "bufferlen",
            "isdataat",
            "byte_test",
            "byte_jump",
            "byte_extract",
            "byte_math",
        )
        for i, (name, raw) in enumerate(opts):
            key = name
            val = raw if raw is not None else ""
            if key in SNORT2_ONLY:
                raise ParseError(
                    f"'{key}' as a separate option is Snort 2 only. {SNORT2_HINT}"
                )
            if (
                raw is None
                and (key in BUFFERS or key in GAP_BUFFERS)
                and i > 0
                and opts[i - 1][0] == "content"
                and not any(n in uses for n, _ in opts[i + 1 :])
            ):
                raise ParseError(
                    f"buffer '{key}' after the last content modifies that content in Snort 2; "
                    f"in Snort 3 it would apply to nothing. {SNORT2_HINT}"
                )
            if key in META:
                v = unquote(val) if key in ("msg", "rem") else val
                if key == "reference":
                    self.meta["reference"].append(v)
                else:
                    self.meta[key] = v
                target = (
                    "property description" if key == "msg" else "XML header comment"
                )
                self.row(key, v, MAPPED, target, "")
            elif key == "service":
                self.map_service(val)
            elif key in ("http_header", "http_raw_header") and val:
                fm = re.search(r"\bfield\s+([A-Za-z0-9_-]+)", val)
                fkey = f"http_header.{fm.group(1).lower()}" if fm else ""
                if fkey in BUFFERS:
                    buf = fkey
                    mmt, verdict, cap, note = BUFFERS[fkey]
                    self.row(key, val, verdict, mmt, note, cap=cap)
                else:
                    buf = key
                    self.row(
                        key,
                        val,
                        APPROX,
                        self.buf_attr(key),
                        f"header selection {val!r} has no MMT attribute: the draft scans the request payload",
                        cap="PARTIAL",
                    )
            elif key in ("http_uri", "http_raw_uri") and val:
                buf = key
                self.row(
                    key,
                    val,
                    APPROX,
                    "http.uri",
                    f"URI part {val!r}: the draft matches the whole URI",
                    cap="PARTIAL",
                )
            elif key in BUFFERS:
                buf = key
                mmt, verdict, cap, note = BUFFERS[key]
                self.row(
                    key,
                    "",
                    verdict,
                    self.buf_attr(key),
                    note or "sticky buffer",
                    cap=cap,
                )
            elif key in GAP_BUFFERS:
                buf = key
                self.row(
                    key, val, GAP, "-", "no MMT-DPI attribute for this buffer or option"
                )
            elif key == "content":
                quoted, mods = split_content(val)
                if (
                    buf == "pkt_data"
                    and i + 1 < len(opts)
                    and (opts[i + 1][0] in BUFFERS or opts[i + 1][0] in GAP_BUFFERS)
                ):
                    note = (
                        f"content {quoted} is on pkt_data and is followed by '{opts[i + 1][0]}': Snort 3 "
                        f"applies that buffer to the NEXT content, Snort 2 to this one"
                    )
                    self.assumptions.append(
                        note
                        + (
                            "; confirmed Snort 3 (--snort3)"
                            if self.snort3
                            else "; if this is a Snort 2 rule, convert it with "
                            "scripts/to_snort3.sh first"
                        )
                    )
                    if not self.snort3:
                        self.row(
                            "snort_version",
                            "ambiguous",
                            APPROX,
                            "Snort 3 reading",
                            note
                            + ": confirm the rule is Snort 3 (--snort3) or convert it",
                            cap="PARTIAL",
                        )
                        self.todo.append(
                            "Snort 2 or 3? "
                            + note
                            + ". Confirm Snort 3 and re-parse with --snort3, "
                            "or convert the rule with scripts/to_snort3.sh"
                        )
                last = self.add_content(quoted, buf)
                for mod in mods:
                    mname, _, mval = mod.partition(" ")
                    if mname in CONTENT_MODS:
                        self.add_modifier(last, mname, mval.strip())
                    else:
                        self.row(
                            mname,
                            mval.strip(),
                            GAP,
                            "-",
                            f"content modifier '{mname}' is not supported",
                        )
            elif key == "flow":
                self.flow = val
                if re.search(r"\b(to_client|from_server)\b", val):
                    self.row(
                        "flow",
                        val,
                        APPROX,
                        "server-side attributes or src port",
                        "response direction: the draft adds no direction condition; bind it with a "
                        "response-side attribute or the server port",
                        cap="PARTIAL",
                    )
                    self.todo.append(f"flow:{val}: add a response-direction condition")
                else:
                    self.row(
                        "flow",
                        val,
                        APPROX,
                        "(implied)",
                        "MMT works per packet: to_server/established are implied by request-side attributes "
                        "(http.method, http.uri, ...) or by the port side; no stream state",
                        cap="none",
                    )
            elif key == "dsize":
                self.map_payload_len("dsize", val)
            elif key == "flags":
                self.map_flags(val)
            elif key == "bufferlen" and (
                buf not in BUFFERS or BUFFERS[buf][1] != MAPPED or "," in val
            ):
                self.row(
                    key,
                    val,
                    GAP,
                    "-",
                    f"bufferlen {val!r} on buffer {buf}: no MMT attribute holds exactly "
                    "that buffer's length (or a relative form)",
                )
            elif key == "bufferlen":
                target = self.buf_attr(buf)
                if target.endswith("p_payload"):
                    self.map_payload_len(key, val)
                    continue
                try:
                    cond = range_expr(f"#strlen({target})", val)
                except ValueError as e:
                    self.row(key, val, GAP, "-", str(e))
                    continue
                self.conds.append(cond)
                self.row(key, val, MAPPED, cond, "")
            elif key in ("itype", "icode", "ttl"):
                attr = {
                    "itype": "icmp.type",
                    "icode": "icmp.code",
                    "ttl": "ip.proto_ttl",
                }[key]
                try:
                    cond = range_expr(attr, val)
                except ValueError as e:
                    self.row(key, val, GAP, "-", str(e))
                    continue
                self.conds.append(cond)
                self.row(key, val, MAPPED, cond, "")
            elif key in ("pcre", "regex"):
                self.row(
                    key,
                    val,
                    APPROX,
                    "em_ helper with POSIX <regex.h>",
                    "PCRE flags/lookarounds may not translate to POSIX ERE; compile once in on_load",
                    cap="PARTIAL",
                )
                self.todo.append(
                    f"{key} {val}: em_ helper with regcomp/regexec over {self.buf_attr(buf)}"
                )
            elif key in (
                "byte_test",
                "byte_jump",
                "byte_extract",
                "isdataat",
                "byte_math",
            ):
                self.row(
                    key,
                    val,
                    APPROX,
                    f"em_ helper over {self.buf_attr('pkt_data')}",
                    "hand-written byte arithmetic; bound by payload_len",
                    cap="PARTIAL",
                )
                self.todo.append(f"{key}:{val}: em_ helper over the payload")
            elif key == "detection_filter":
                self.row(
                    key,
                    val,
                    APPROX,
                    "THEN chain + delay window, or an em_ counter",
                    "rate/count logic must be tested on a lab capture (real timing)",
                    cap="PARTIAL",
                )
                self.todo.append(
                    f"{key}:{val}: multi-event THEN with back-references or an em_ counter"
                )
            elif key in ("flowbits", "xbits"):
                self.row(
                    key,
                    val,
                    APPROX,
                    "multi-event THEN/BEFORE",
                    "flowbits:set in rule A + isset in rule B -> one property, event 1 = A, event 2 = B; "
                    "needs the whole rule set",
                    cap="PARTIAL",
                )
                self.todo.append(f"{key}:{val}: merge with the rule that sets the bit")
            elif key in ("tag", "replace", "react", "rewrite"):
                self.row(key, val, GAP, "-", "no mmt-security equivalent")
            elif (
                raw is None
            ):  # an unknown option without a value is most likely a sticky buffer
                buf = key
                self.row(
                    key,
                    "",
                    GAP,
                    "-",
                    "unknown keyword without a value (taken as a buffer with no MMT "
                    "attribute, so the contents after it are GAP)",
                )
            else:
                self.row(key, val, GAP, "-", "keyword not supported by the converter")
        self.check_app_scope()
        if "msg" not in self.meta:
            raise ParseError("rule has no msg")
        if "sid" not in self.meta:
            raise ParseError("rule has no sid")
        for k in ("sid", "rev", "gid", "priority"):
            if k in self.meta and not re.fullmatch(r"\d+", self.meta[k].strip()):
                raise ParseError(f"{k} must be a number, got {self.meta[k]!r}")
            if k in self.meta:
                self.meta[k] = self.meta[k].strip()
        if "classtype" in self.meta and not re.fullmatch(
            r"[A-Za-z0-9_.-]+", self.meta["classtype"].strip()
        ):
            raise ParseError(
                f"classtype must match [A-Za-z0-9_.-]+, got {self.meta['classtype']!r}"
            )

    def map_service(self, val):
        for svc in [x.strip().lower() for x in val.split(",") if x.strip()]:
            self.services = getattr(self, "services", []) + [svc]
            if svc in APP_PROTOS:
                self.row(
                    "service",
                    svc,
                    APPROX,
                    f"{APP_PROTOS[svc][0]}.* attributes (MMT-DPI classification)",
                    "Snort matches only flows its wizard identifies as this service; the draft relies on "
                    "the service's MMT attributes being present",
                    cap="none",
                )
            else:
                self.row(
                    "service",
                    svc,
                    APPROX,
                    "(no condition)",
                    f"no MMT-DPI dissector mapped for service '{svc}': the draft does not restrict it",
                    cap="PARTIAL",
                )
                self.todo.append(
                    f"service:{svc}: restrict the rule to that protocol or accept the broader match"
                )

    def check_app_scope(self):
        """An app-layer rule (header protocol or service) must keep a condition on that protocol's MMT
        attributes; a draft made only of payload/port conditions would match any packet of the L4."""
        wanted = set()
        p = self.proto.lower()
        if p in APP_PROTOS:
            wanted.add(APP_PROTOS[p][0])
        for svc in getattr(self, "services", []):
            if svc in APP_PROTOS:
                wanted.add(APP_PROTOS[svc][0])
        used = (
            " ".join(self.conds)
            + " "
            + " ".join(
                self.buf_attr(c["buffer"])
                for c in self.contents
                if c["row"]["verdict"] != GAP
            )
        )
        fl = getattr(self, "flow", "")
        if (
            re.search(r"\b(to_server|from_client)\b", fl)
            and "dest_port" not in " ".join(self.conds)
            and not re.search(r"\b(http|ssl|dns|ftp|smtp)\.", used)
        ):
            self.row(
                "flow_direction",
                fl,
                APPROX,
                "(no direction condition in the draft)",
                "to_server with no destination port and no request-side attribute: the draft matches "
                "both directions",
                cap="PARTIAL",
            )
            self.todo.append(
                f"flow:{fl}: bind the direction (destination port or a request-side attribute)"
            )
        for d in sorted(wanted):
            if not re.search(rf"\b{re.escape(d)}\.", used):
                self.row(
                    "app_scope",
                    d,
                    APPROX,
                    f"{d}.* (no such condition in the draft)",
                    f"the rule is limited to {d} traffic but no draft condition uses a {d}.* attribute: "
                    f"it would match any {self.l4} packet",
                    cap="PARTIAL",
                )
                self.todo.append(
                    f"limit the rule to {d} traffic: add a condition on a {d}.* attribute "
                    "(for flow:to_server, a request-side one such as http.method)"
                )

    def tcp_only(self):
        """An 'ip' (or 'pkthdr') rule: Snort matches every IP packet, the draft reads TCP attributes."""
        return L4.get(self.proto.lower(), "") is None

    def map_payload_len(self, key, val):
        """dsize, and bufferlen on pkt_data/raw_data: the <l4>.p_payload length, per protocol."""
        if self.l4 not in (
            "tcp",
            "udp",
        ):  # icmp: MMT-DPI has no ICMP payload length attribute
            self.row(
                key,
                val,
                APPROX,
                f"em_ helper over {self.l4}.p_payload",
                f"payload size of the '{self.proto}' rule: MMT-DPI has no length attribute for this "
                "payload, so the draft has no size condition",
                cap="PARTIAL",
            )
            self.todo.append(
                f"{key}:{val} on the {self.proto} payload: write an em_ helper that bounds "
                "the payload size from a verified length (ip.tot_len minus headers)"
            )
            return
        attr = "tcp.payload_len" if self.l4 == "tcp" else "(udp.len - 8)"
        try:
            cond = range_expr(attr, val)
        except ValueError as e:
            self.row(key, val, GAP, "-", str(e))
            return
        self.conds.append(cond)
        if self.tcp_only():
            self.row(
                key,
                val,
                APPROX,
                cond,
                f"'{self.proto}' rule: the draft checks the TCP payload size only",
                cap="PARTIAL",
            )
            self.todo.append(
                f"{key}:{val} on an '{self.proto}' rule: the draft covers the TCP payload only; "
                "add UDP/ICMP variants or an em_ helper bounded by a verified length"
            )
        else:
            self.row(
                key,
                val,
                MAPPED if self.l4 == "tcp" else APPROX,
                cond,
                "payload size of the packet",
            )

    def buf_attr(self, buf):
        mmt = BUFFERS.get(buf, ("payload",))[0]
        return f"{self.l4}.p_payload" if mmt == "payload" else mmt

    def add_content(self, raw, buf):
        neg = raw.strip().startswith("!")
        data = content_bytes(raw.strip()[1:] if neg else raw)
        c = {
            "index": len(self.contents) + 1,
            "raw": raw,
            "bytes_hex": data.hex(),
            "negated": neg,
            "buffer": buf,
            "mods": {},
        }
        c["text"] = data.decode("latin-1")
        self.contents.append(c)
        if buf in BUFFERS:
            _mmt, verdict, cap, note = BUFFERS[buf]
        else:
            verdict, cap, note = GAP, "BLOCKED", f"buffer {buf} has no MMT attribute"
        if (
            verdict != GAP
            and self.buf_attr(buf).endswith("p_payload")
            and (self.l4 not in ("tcp", "udp") or self.tcp_only())
        ):
            verdict, cap = APPROX, "PARTIAL"
            note = (
                f"payload of a '{self.proto}' rule: MMT-DPI has no payload length for it (the draft reads "
                f"{self.buf_attr(buf)} with length 0, i.e. never matches)"
                if self.l4 not in ("tcp", "udp")
                else f"'{self.proto}' rule: the draft matches the TCP payload only"
            )
            self.todo.append(
                f"content {raw} on the {self.proto} payload: write an em_ helper bounded by a "
                "verified length (ip.tot_len minus headers), or add UDP/ICMP variants"
            )
        self.row(
            "content",
            raw,
            verdict,
            self.buf_attr(buf) if verdict != GAP else "-",
            note,
            cap=cap,
        )
        c["row"] = self.mapping[-1]
        return c

    def add_modifier(self, c, key, val):
        if key in ("depth", "offset", "distance", "within"):
            if not re.fullmatch(r"-?\d+", val or ""):
                self.row(
                    key,
                    val,
                    GAP,
                    "-",
                    f"{key} with a byte_extract variable is not supported",
                )
                return
            if key in ("depth", "offset") and int(val) < 0:
                self.row(
                    key,
                    val,
                    GAP,
                    "-",
                    f"negative {key} is not supported (the draft helper takes a byte "
                    "position from the start of the buffer)",
                )
                return
            c["mods"][key] = int(val)
        else:
            c["mods"][key] = True
        if key in ("distance", "within"):
            self.row(
                key,
                val,
                APPROX,
                "independent search",
                "relative position to the previous content is not enforced by the draft helper",
                cap="PARTIAL",
            )
        elif key == "rawbytes":
            self.row(key, "", MAPPED, "(no-op)", "MMT payload is raw bytes")
        elif key.startswith("fast_pattern"):
            c["mods"].pop(key, None)
            self.row(key, val, MAPPED, "(no-op)", "performance hint only")
        else:
            self.row(key, val, MAPPED, f"em_ helper ({key})", "")

    def map_flags(self, val):
        spec = val.split(",")[0].strip()
        mod = spec[0] if spec and spec[0] in "+*!" else ""
        letters = spec[1:] if mod else spec
        if mod == "" and len(letters) > 1 and letters[-1] in "+*!":
            mod, letters = letters[-1], letters[:-1]
        if (
            not letters
            or any(ch not in TCP_FLAG_BITS and ch != "0" for ch in letters)
            or "," in val
        ):
            self.row(
                "flags",
                val,
                APPROX if "," in val else GAP,
                "tcp.flags",
                "flag mask/ignore list needs an em_ helper"
                if "," in val
                else f"bad flags {val!r}",
                cap="PARTIAL" if "," in val else "BLOCKED",
            )
            if "," in val:
                self.todo.append(f"flags:{val}: em_ helper masking tcp.flags")
            return
        bits = sum(TCP_FLAG_BITS.get(ch, 0) for ch in letters)
        if mod == "":
            cond = f"(tcp.flags == {bits})"
        elif mod == "!":
            parts = [f"(tcp.{TCP_FLAG_ATTR[ch]} == 0)" for ch in letters if ch != "0"]
            if not parts:
                self.row(
                    "flags", val, GAP, "-", "!0 (some flag set) needs an em_ helper"
                )
                return
            cond = join(parts, "&amp;&amp;")
        else:
            parts = [f"(tcp.{TCP_FLAG_ATTR[ch]} == 1)" for ch in letters if ch != "0"]
            cond = join(parts, "&amp;&amp;" if mod == "+" else "||")
        self.conds.append(cond)
        self.row("flags", val, MAPPED, cond, "")

    def summary(self):
        counts = {MAPPED: 0, APPROX: 0, GAP: 0}
        cap = "none"
        for r in self.mapping:
            counts[r["verdict"]] += 1
            if CAP_ORDER[r["cap"]] > CAP_ORDER[cap]:
                cap = r["cap"]
        if self.todo and cap == "none":
            cap = "PARTIAL"  # a TODO left in the draft: never COMPLETE until resolved
        status = {"none": "COMPLETE", "PARTIAL": "PARTIAL", "BLOCKED": "BLOCKED"}[cap]
        return dict(counts, status_cap=status)

    def as_json(self):
        contents = [{k: v for k, v in c.items() if k != "row"} for c in self.contents]
        return {
            "sid": self.meta.get("sid"),
            "rev": self.meta.get("rev"),
            "gid": self.meta.get("gid"),
            "msg": self.meta.get("msg"),
            "service_rule": self.service_rule,
            "classtype": self.meta.get("classtype"),
            "reference": self.meta["reference"],
            "action": self.action,
            "proto": self.proto,
            "direction": self.direction,
            "src": {"addr": self.src, "port": self.sport},
            "dst": {"addr": self.dst, "port": self.dport},
            "contents": contents,
            "mapping": self.mapping,
            "assumptions": self.assumptions,
            "todo": self.todo,
            "summary": self.summary(),
            "rule": self.text,
        }


def join(parts, op):
    if not parts:
        return ""
    expr = parts[-1]
    for p in reversed(parts[:-1]):
        expr = f"({p}{op}{expr})"
    return expr


def range_expr(attr, val):
    v = val.strip().replace(" ", "")
    m = re.fullmatch(r"(\d+)<>(\d+)", v)
    if m:
        return f"(({attr} &gt; {m.group(1)})&amp;&amp;({attr} &lt; {m.group(2)}))"
    m = re.fullmatch(r"(<=|>=|<|>|!|=)?(\d+)", v)
    if not m:
        raise ValueError(f"unsupported range {val!r}")
    op = {
        "<": "&lt;",
        ">": "&gt;",
        "<=": "&lt;=",
        ">=": "&gt;=",
        "!": "!=",
        "=": "==",
        None: "==",
    }[m.group(1)]
    return f"({attr} {op} {m.group(2)})"


def port_expr(attr, val):
    v = val.strip()
    neg = v.startswith("!")
    if neg:
        v = v[1:]
    if v.startswith("[") and v.endswith("]"):
        items = [x.strip() for x in v[1:-1].split(",") if x.strip()]
    else:
        items = [v]
    parts = []
    for it in items:
        if it.startswith(("!", "[")):
            raise ValueError(
                f"nested or negated port list item {it!r} is not supported"
            )
        m = re.fullmatch(r"(\d*):(\d*)", it)
        if m:
            lo, hi = m.group(1), m.group(2)
            sub = []
            if lo:
                sub.append(f"({attr} &gt;= {lo})")
            if hi:
                sub.append(f"({attr} &lt;= {hi})")
            parts.append(join(sub, "&amp;&amp;"))
        elif it.isdigit():
            parts.append(f"({attr} == {it})")
        else:
            raise ValueError(f"port {it!r} is not a number, range or list")
    expr = join(parts, "||")
    if neg:
        if len(items) == 1 and items[0].isdigit():
            return f"({attr} != {items[0]})"
        raise ValueError("negated port lists/ranges need an em_ helper")
    return expr


# ---------------------------------------------------------------- XML draft
def c_literal(data):
    out = ""
    for b in data:
        ch = chr(b)
        out += ch if (ch.isalnum() or ch in " _-./:,=@") and b < 128 else f"\\{b:03o}"
    return f'"{out}"'


def xml_attr(text):
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def xml_comment(text):
    """Make rule text safe inside an XML comment AND inside a C comment within CDATA: printable ASCII
    only (others as \\xNN), no run of '-' (XML forbids '--'), no '*/' or '/*', no ']]>'. Every caller
    follows the text with whitespace, so a trailing '-' cannot meet the closing '-->'."""
    out = "".join(ch if 32 <= ord(ch) < 127 else f"\\x{ord(ch):02x}" for ch in text)
    out = re.sub(r"-{2,}", lambda m: "\\x2d" * len(m.group()), out)
    return out.replace("*/", "\\x2a/").replace("/*", "/\\x2a").replace("]]>", "]]\\x3e")


def safe_description(text):
    """mmt-security's compile_rule copies a property description raw into a C string literal and a
    C comment (src/lib/gen_code.c): keep only characters that cannot end either."""
    return re.sub(
        r"[^A-Za-z0-9 _.,:;=@#%()\[\]{}'!+|$^~/<>&-]", "_", text
    )  # no " \\ * ? (trigraphs)


def draft_xml(rule, pid, name):
    j = rule.as_json()
    conds = list(rule.conds)
    helpers = []
    pref = f"em_sn2m_{pid}"
    for c in rule.contents:
        if c["row"]["verdict"] == GAP:
            continue
        attr = rule.buf_attr(c["buffer"])
        data = bytes.fromhex(c["bytes_hex"])
        mods = c["mods"]
        simple = (
            not mods.get("nocase")
            and not any(
                k in mods for k in ("depth", "offset", "startswith", "endswith")
            )
            and re.fullmatch(r"[A-Za-z0-9 _./:=@,-]+", c["text"] or "")
            and not attr.endswith("p_payload")
        )
        if simple:
            conds.append(
                f"(#strstr({attr}, '{c['text']}') {'==' if c['negated'] else '!='} 0)"
            )
            continue
        fn = f"{pref}_c{c['index']}"
        nocase = 1 if mods.get("nocase") else 0
        off = mods.get("offset", 0)
        depth = len(data) if mods.get("startswith") else mods.get("depth", 0)
        anchor_end = 1 if mods.get("endswith") else 0
        desc = f"content {c['index']}: {c['raw']} {' '.join(sorted(mods))} on {attr}"
        if attr.endswith("p_payload"):
            sig = "const void *buf, double len"
            call = "(const char *) buf, len > 0 ? (size_t) len : 0"
            if rule.l4 == "tcp":
                use = f"#{fn}({attr}, tcp.payload_len)"
            elif rule.l4 == "udp":
                use = f"#{fn}({attr}, (udp.len - 8))"
            else:  # no payload length attribute in MMT-DPI: never matches until the TODO is resolved
                use = f"#{fn}({attr}, 0)"
        else:
            sig = "const char *buf"
            call = "buf, buf ? strlen( buf ) : 0"
            use = f"#{fn}({attr})"
        helpers.append(
            f"/* {xml_comment(desc)} */\nstatic inline int {fn}( {sig} ){{\n"
            f"\treturn {pref}_find( {call}, {c_literal(data)}, {len(data)}, {nocase}, {off}, {depth}, {anchor_end} );\n}}"
        )
        conds.append(f"({use} == {0 if c['negated'] else 1})")
    if not conds:
        raise ParseError(
            "no MAPPED or APPROX condition to convert (every match keyword is a GAP): "
            "status BLOCKED, write the DPI request instead of a rule"
        )
    expr = join(conds, "&amp;&amp;")
    todos = "".join(f"\n     TODO: {xml_comment(t)}" for t in rule.todo)
    refs = ", ".join(j["reference"]) or "-"
    header = (
        f"<!-- Property {pid}: converted from Snort sid {j['gid'] or 1}:{j['sid']} rev {j['rev']}: {xml_comment(j['msg'])}\n"
        f"     classtype: {xml_comment(j['classtype'] or 'none')}; reference: {xml_comment(refs)}\n"
        f"     Converted by snort-to-mmt-rule; status cap {j['summary']['status_cap']}.{todos}\n"
        f"     Original rule:\n     {xml_comment(j['rule'])} -->"
    )
    body = ""
    if helpers:
        find = (
            f"static inline int {pref}_find( const char *buf, size_t len, const char *pat, size_t plen,\n"
            f"\t\tint nocase, size_t offset, size_t depth, int anchor_end ){{\n"
            f"\tsize_t i, j, end = len;\n"
            f"\tif( buf == NULL || plen == 0 || len < plen ) return 0;\n"
            f"\tif( anchor_end ) offset = len - plen;\n"
            f"\tif( depth > 0 && offset + depth < end ) end = offset + depth;\n"
            f"\tfor( i = offset; i + plen <= end; i++ ){{\n"
            f"\t\tfor( j = 0; j < plen; j++ ){{\n"
            f"\t\t\tint a = (unsigned char) buf[ i + j ], b = (unsigned char) pat[ j ];\n"
            f"\t\t\tif( nocase ){{ a = tolower( a ); b = tolower( b ); }}\n"
            f"\t\t\tif( a != b ) break;\n"
            f"\t\t}}\n"
            f"\t\tif( j == plen ) return 1;\n"
            f"\t}}\n"
            f"\treturn 0;\n}}"
        )
        body = (
            "<embedded_functions><![CDATA[\n#include <ctype.h>\n\n"
            + find
            + "\n\n"
            + "\n\n".join(helpers)
            + "\n]]></embedded_functions>\n"
        )
    return (
        f"<beginning>\n{header}\n"
        f'<property value="THEN" delay_units="s" delay_min="0" delay_max="0" property_id="{pid}" type_property="ATTACK"\n'
        f'    description="{xml_attr(safe_description(j["msg"]))}">\n'
        f'    <event value="COMPUTE" event_id="1" description="{xml_attr(name)}: Snort sid {j["sid"]} match"\n'
        f'           boolean_expression="{expr}"/>\n'
        f'    <event value="COMPUTE" event_id="2" description="Print IP source and destination addresses"\n'
        f'           boolean_expression="(ip.src != ip.dst)"/>\n'
        f"</property>\n{body}</beginning>\n"
    )


# ---------------------------------------------------------------- main
def read_rules(text):
    rules, cur = [], ""
    for line in text.splitlines():
        s = line.strip()
        if cur:
            s = cur + " " + s
            cur = ""
        if s.endswith("\\"):
            cur = s[:-1]
            continue
        if not s or s.startswith("#"):
            continue
        rules.append(s)
    return rules


def main(argv):
    ap = argparse.ArgumentParser(
        prog="snort_parse.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.error = usage_error
    ap.add_argument("rule", nargs="?", help="rule text (quote it)")
    ap.add_argument("--file", help="rule file, '-' for stdin")
    ap.add_argument("--sid", help="select the rule with this sid")
    ap.add_argument("--var", action="append", default=[], help="NAME=VALUE for $NAME")
    ap.add_argument("--format", choices=["json", "xml"], default="json")
    ap.add_argument(
        "--snort3",
        action="store_true",
        help="the rule is known to be Snort 3: read 'content; <buffer>; content' the Snort 3 way "
        "without capping the status",
    )
    ap.add_argument("--id", help="property_id for --format xml (from next_rule_id.sh)")
    ap.add_argument(
        "--name", default="snort_rule", help="short name used in the event description"
    )
    a = ap.parse_args(argv)
    if bool(a.rule) == bool(a.file):
        usage_error("give either a rule text or --file <rules file>")
    variables = {}
    for v in a.var:
        k, sep, val = v.partition("=")
        if not sep or not k:
            usage_error(f"--var needs NAME=VALUE, got {v!r}")
        variables[k.lstrip("$")] = val
    if not re.fullmatch(r"[a-z0-9_]+", a.name):
        usage_error(f"--name must match [a-z0-9_]+, got {a.name!r}")
    if a.format == "xml" and not (a.id or "").isdigit():
        usage_error(
            "--format xml needs --id <property_id> (scripts/next_rule_id.sh in mmt-rule-generator)"
        )
    if a.file:
        try:
            if a.file == "-":
                text = sys.stdin.read()
            else:
                with open(a.file, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
        except OSError as e:
            usage_error(f"cannot read {a.file}: {e.strerror}")
        texts = read_rules(text)
    else:
        texts = [a.rule]
    rules, errors = [], []
    for t in texts:
        if a.sid and not re.search(rf"\bsid\s*:\s*{re.escape(a.sid)}\s*;", t):
            continue
        try:
            rules.append(Rule(t, variables, a.snort3))
        except ParseError as e:
            errors.append(f"{e} in: {t[:120]}")
    for e in errors:
        print(f"Error: {e}", file=sys.stderr)
    if not rules:
        if not errors:
            print(
                f"Error: no rule{' with sid ' + a.sid if a.sid else ''} found. Check the input or --sid.",
                file=sys.stderr,
            )
        return 2
    if a.format == "xml":
        if len(rules) != 1:
            usage_error(
                f"--format xml needs exactly one rule, got {len(rules)}; select one with --sid"
            )
        try:
            sys.stdout.write(draft_xml(rules[0], a.id, a.name))
        except ParseError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 2
    else:
        json.dump({"rules": [r.as_json() for r in rules]}, sys.stdout, indent=1)
        sys.stdout.write("\n")
    return 2 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
