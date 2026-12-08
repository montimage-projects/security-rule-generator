#!/usr/bin/env python3
"""Truncation-aware testing for test_rule.sh --snaplen N (#101). Stdlib only; one byte-identical copy per generator skill.

Usage:
  snaplen.py cut N IN OUT          cut every packet of IN to at most N bytes with Wireshark's
                                   editcap -F <IN's format> -s N, written to OUT (pcap stays pcap, pcapng
                                   stays pcapng); prints OUT's sha256
  snaplen.py lint --engine snort|suricata|mmt RULE
                                   one "<line>: ..." finding per app-layer keyword of RULE that a frame
                                   cut to the capture's snap length may never reach; nothing when none
  snaplen.py --help

Why: a dataset cut to a short snap length (Kitsune: 200 bytes per packet) leaves the IP length field
larger than the captured bytes. Snort 3 and Suricata 7 then stop decoding past IP (116:6 /
ipv4.trunc_pkt), and their HTTP, TLS and stream parsers give up on the gaps. A rule that needs them stays
silent on that dataset, while a rule built on per-packet header fields and payload bytes still fires.

What lint reports (text outside quoted strings and comments only):
  snort     http_* buffers, ssl_state, ssl_version, file_data, file_type, js_data, vba_data, base64_data,
            service, appids, sip_*, dce_*, dnp3_*, modbus_*, gtp_*, mms_*, s7commplus_*, cip_*, iec104_*,
            stream_size, stream_reassemble, flow:only_stream, and a service in the rule header
            (alert http (...)): anything but ip, icmp, tcp, udp
  suricata  tls.* / tls_*, ja3.* / ja3s.* / ja3_* / ja4.*, http.* / http_* (sticky buffers and legacy
            modifiers), http2.*, dns.*, ssh.*, smb.*, krb5*, dcerpc.*, file.data / file_data and the other
            file keywords, smtp.*, sip.*, snmp.*, mqtt.*, quic.*, ike.*, ftp*, ldap.*, ... , urilen,
            app-layer-event, app-layer-protocol, stream_size, ssl_state, ssl_version, flow:only_stream, and
            an app-layer protocol or tcp-stream in the rule header (alert http/tls/dns/ssh/smb/... )
  mmt       attributes of protocols that MMT-DPI fills from a whole L7 message, possibly over several
            packets: http, http2, ssl, tls, ftp, smtp, pop, imap, sip, rtsp, smb, quic (proto.attr in a
            boolean_expression). Header attributes (eth, arp, ip, ipv6, icmp, tcp, udp, meta) and payload
            bytes (tcp.p_payload, tcp.payload_len) are per packet and never reported: the Kitsune MMT rule on
            them fired on the cut traffic.
Exit: 0 done (findings or not), 1 usage or environment error (editcap missing or failing, unreadable file).
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys

SNORT_EXACT = {
    "ssl_state",
    "ssl_version",
    "file_data",
    "file_type",
    "js_data",
    "vba_data",
    "base64_data",
    "service",
    "appids",
    "stream_size",
    "stream_reassemble",
}
SNORT_PREFIX = (
    "http_",
    "sip_",
    "dce_",
    "dnp3_",
    "modbus_",
    "gtp_",
    "mms_",
    "s7commplus_",
    "cip_",
    "iec104_",
)
SNORT_PACKET_PROTOS = {"ip", "icmp", "tcp", "udp"}
SURICATA_EXACT = {
    "file_data",
    "filename",
    "fileext",
    "filemagic",
    "filestore",
    "filesize",
    "filemd5",
    "filesha1",
    "filesha256",
    "app-layer-event",
    "app-layer-protocol",
    "stream_size",
    "ssl_state",
    "ssl_version",
    "urilen",
    "uricontent",
    "ftpbounce",
    "modbus",
    "tls_store",
    "tftp",
}
SURICATA_PREFIX = (
    "tls.",
    "tls_",
    "ja3.",
    "ja3s.",
    "ja3_",
    "ja3s_",
    "ja4.",
    "http.",
    "http_",
    "http2.",
    "dns.",
    "dns_",
    "ssh.",
    "ssh_",
    "smb.",
    "krb5",
    "dcerpc.",
    "dce_",
    "file.",
    "smtp.",
    "sip.",
    "snmp.",
    "mqtt.",
    "rfb.",
    "quic.",
    "ike.",
    "nfs.",
    "nfs_",
    "dnp3.",
    "dnp3_",
    "enip.",
    "cip_",
    "ftp.",
    "ftpdata_",
    "dhcp.",
    "ldap.",
    "pgsql.",
    "websocket.",
    "rdp.",
    "bittorrent",
    "sdp.",
    "smtp_",
)
SURICATA_PACKET_PROTOS = {
    "ip",
    "ipv4",
    "ip4",
    "ipv6",
    "ip6",
    "tcp",
    "tcp-pkt",
    "udp",
    "icmp",
    "icmpv4",
    "icmpv6",
    "pkthdr",
    "sctp",
    "ether",
    "arp",
}
MMT_PROTOS = {
    "http",
    "http2",
    "ssl",
    "tls",
    "ftp",
    "smtp",
    "pop",
    "imap",
    "sip",
    "rtsp",
    "smb",
    "quic",
}
STREAM = {"stream_size", "stream_reassemble"}
WHY = {
    "snort": "Snort 3 does not decode a cut frame past IP (116:6) and its parsers give up on gaps",
    "suricata": "Suricata 7 does not decode a cut frame past IP (ipv4.trunc_pkt) and its parsers give up on gaps",
    "mmt": "a cut frame can end before the field, so MMT-DPI may never fill it",
}
ADVICE = {
    "snort": "prefer per-packet header and byte tests (flags, dsize, ttl, seq; content with offset/depth on pkt_data; byte_test)",
    "suricata": "prefer per-packet header and byte tests (flags, dsize, ttl, seq, tcp.hdr/ipv4.hdr; content with offset/depth; byte_test)",
    "mmt": "prefer per-packet header attributes and payload bytes (ip.*, tcp.*, udp.*, tcp.p_payload, tcp.payload_len)",
}


def die(msg: str) -> None:
    print(f"Error: {msg}", file=sys.stderr)
    sys.exit(1)


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def cut(n: str, src: str, dst: str) -> None:
    if not re.fullmatch(r"[1-9][0-9]*", n):
        die(f"cut: N must be a positive integer, got {n!r}")
    editcap = shutil.which("editcap")
    if not editcap:
        die(
            "editcap not found on the host; --snaplen cuts the traces with Wireshark's editcap -s N "
            "(Debian/Ubuntu: apt install wireshark-common; macOS: brew install wireshark)"
        )
    try:
        with open(src, "rb") as f:
            magic = f.read(4)
    except OSError as e:
        die(f"cut: cannot read {src}: {e}")
    # editcap writes pcapng unless told otherwise: keep the input's format, so the engine reads the same kind of file
    fmt = {
        b"\xd4\xc3\xb2\xa1": "pcap",
        b"\xa1\xb2\xc3\xd4": "pcap",
        b"\x4d\x3c\xb2\xa1": "nsecpcap",
        b"\xa1\xb2\x3c\x4d": "nsecpcap",
        b"\x0a\x0d\x0d\x0a": "pcapng",
    }.get(magic)
    if not fmt:
        die(
            f"cut: {src} is neither a pcap nor a pcapng file (magic {magic.hex() or 'none'})"
        )
    done = subprocess.run(
        [editcap, "-F", fmt, "-s", n, src, dst],
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode != 0:
        die(
            f"editcap -s {n} failed on {src} (exit {done.returncode}): {(done.stderr or done.stdout).strip()[:300]}"
        )
    print(sha256(dst))


def rule_options(line: str):
    """(header, [option text]) of one text rule; quoted strings blanked to "", /* */ comments dropped."""
    out, i, quoted = [], 0, False
    while i < len(line):
        c = line[i]
        if quoted:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                quoted = False
                out.append('"')
        elif c == '"':
            quoted = True
            out.append('"')
        elif line.startswith("/*", i):
            end = line.find("*/", i + 2)
            i = len(line) if end < 0 else end + 2
            continue
        else:
            out.append(c)
        i += 1
    text = "".join(out)
    if "(" not in text:
        return text.split(), []
    header, body = text.split("(", 1)
    body = body.split(")", 1)[
        0
    ]  # what follows the closing parenthesis is not an option
    return header.split(), [o.strip() for o in body.split(";") if o.strip()]


def lint_text_rules(text: str, engine: str):
    exact, prefix, protos = (
        (SNORT_EXACT, SNORT_PREFIX, SNORT_PACKET_PROTOS)
        if engine == "snort"
        else (SURICATA_EXACT, SURICATA_PREFIX, SURICATA_PACKET_PROTOS)
    )
    block = False
    for no, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if engine == "snort" and re.match(r"(?i)#begin", stripped):
            block = True
        if block:
            if re.match(r"(?i)#end", stripped):
                block = False
            continue
        if not stripped or stripped.startswith("#"):
            continue
        header, options = rule_options(raw)
        found = []
        if len(header) >= 2 and header[1].lower() not in protos:
            found.append(
                (
                    f"alert {header[1]}",
                    "(rule header) needs "
                    + (
                        "stream reassembly"
                        if header[1].lower() == "tcp-stream"
                        else "the app-layer parser"
                    ),
                )
            )
        for opt in options:
            key, _, value = opt.partition(":")
            key = key.strip().lower()
            if key in exact or key.startswith(prefix):
                found.append(
                    (
                        key,
                        "needs stream reassembly"
                        if key in STREAM
                        else "needs the app-layer parser",
                    )
                )
            elif key == "flow" and re.search(r"\bonly_stream\b", value):
                found.append(("flow:only_stream", "needs stream reassembly"))
        seen = set()
        for kw, why in found:
            if kw in seen:
                continue
            seen.add(kw)
            yield no, kw, why


def lint_mmt(text: str):
    # XML comments become blank lines, so line numbers stay right
    text = re.sub(
        r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.DOTALL
    )
    for m in re.finditer(r"""boolean_expression\s*=\s*("[^"]*"|'[^']*')""", text):
        expr = m.group(1)[1:-1]
        expr = re.sub(
            r"&quot;.*?&quot;|'[^']*'", "''", expr
        )  # string literals are values, not attributes
        no = text.count("\n", 0, m.start()) + 1
        seen = set()
        for a in re.finditer(
            r"(?<![\w.])([A-Za-z][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)", expr
        ):
            proto, attr = a.group(1).lower(), a.group(2)
            if proto in MMT_PROTOS and f"{proto}.{attr}" not in seen:
                seen.add(f"{proto}.{attr}")
                yield no, f"{proto}.{attr}", f"needs MMT-DPI's {proto} parser"


def lint(engine: str, path: str) -> None:
    try:
        with open(path, "rb") as f:
            text = f.read().decode("latin-1")
    except OSError as e:
        die(f"lint: cannot read {path}: {e}")
    found = lint_mmt(text) if engine == "mmt" else lint_text_rules(text, engine)
    for no, kw, why in found:
        print(f"{no}: '{kw}' {why}: {WHY[engine]}; {ADVICE[engine]}")


def main(argv: list[str]) -> None:
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        sys.exit(0 if argv else 1)
    if argv[0] == "cut":
        if len(argv) != 4:
            die("usage: snaplen.py cut N IN OUT")
        cut(argv[1], argv[2], argv[3])
    elif argv[0] == "lint":
        if len(argv) != 4 or argv[1] != "--engine" or argv[2] not in ADVICE:
            die("usage: snaplen.py lint --engine snort|suricata|mmt RULE")
        lint(argv[2], argv[3])
    else:
        die(f"unknown subcommand {argv[0]!r}; run snaplen.py --help")


if __name__ == "__main__":
    main(sys.argv[1:])
