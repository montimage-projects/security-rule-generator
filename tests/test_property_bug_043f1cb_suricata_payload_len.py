"""Property test for 043f1cb (#16): suricata_parse grades dsize, payload bsize and ports per protocol.

Bug: dsize on icmp emitted (icmp.len - 8) and payload bsize emitted <l4>.payload_len (udp.payload_len,
icmp.payload_len), attributes MMT-DPI does not have; ip and pkthdr rules got MAPPED TCP-only conditions,
so their drafts could reach COMPLETE. The fix commit and suricata-mapping.md document the grading:
tcp -> tcp.payload_len MAPPED; udp -> (udp.len - 8) APPROX; icmp -> APPROX capped PARTIAL with no
condition; ip / pkthdr -> APPROX capped PARTIAL (the draft covers TCP only).
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from hypothesis import example, given, settings
from hypothesis import strategies as st

SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "skills"
    / "suricata-to-mmt-rule"
    / "scripts"
    / "suricata_parse.py"
)
FORBIDDEN = ("icmp.len", "icmp.payload_len", "udp.payload_len")


def _load():
    spec = importlib.util.spec_from_file_location("suricata_parse_prop_043f1cb", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SP = _load()

sizes = st.integers(0, 4000)
size_spec = st.one_of(
    sizes.map(str),
    sizes.map(lambda n: f">{n}"),
    sizes.map(lambda n: f"<{n + 1}"),
    st.tuples(sizes, st.integers(1, 500)).map(lambda t: f"{t[0]}<>{t[0] + t[1]}"),
)
protos = st.sampled_from(["tcp", "udp", "icmp", "ip", "pkthdr"])
ports = st.one_of(st.just("any"), st.integers(1, 65535).map(str))
keywords = st.sampled_from(["dsize", "bsize"])


def _rule(proto, port, keyword, spec):
    return f'alert {proto} any any -> any {port} (msg:"p"; {keyword}:{spec}; sid:9000100; rev:1;)'


def _size_rows(rule, keyword):
    return [r for r in rule.as_json()["mapping"] if r["keyword"] == keyword]


@settings(max_examples=200, derandomize=True, deadline=None)
@given(protos, ports, keywords, size_spec)
@example("icmp", "any", "dsize", ">800")
@example("ip", "any", "dsize", ">800")
@example("udp", "53", "bsize", ">100")
def test_payload_length_is_graded_per_protocol(proto, port, keyword, spec):
    text = _rule(proto, port, keyword, spec)
    rule = SP.Rule(text, {})
    data = rule.as_json()
    blob = json.dumps(data)
    for name in FORBIDDEN:
        assert name not in blob, (text, name)
    try:
        xml = SP.draft_xml(rule, "900", "prop")
    except SP.ParseError:
        xml = ""
    for name in FORBIDDEN:
        assert name not in xml, (text, name)

    rows = _size_rows(rule, keyword)
    assert len(rows) == 1, (text, data["mapping"])
    row = rows[0]
    if proto in ("icmp", "ip", "pkthdr"):
        assert data["summary"]["status_cap"] != "COMPLETE", text
        assert row["verdict"] != "MAPPED", text
    if proto == "tcp":
        assert row["verdict"] == "MAPPED" and "tcp.payload_len" in row["mmt"], text
    if proto == "udp":
        assert "(udp.len - 8)" in row["mmt"], text
    if proto in ("ip", "pkthdr") and port != "any":
        port_rows = [r for r in data["mapping"] if r["keyword"] == "dst_port"]
        assert port_rows and all(r["verdict"] != "MAPPED" for r in port_rows), (
            text,
            port_rows,
        )
