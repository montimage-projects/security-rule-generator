"""#101: test_rule.sh --snaplen N cuts the traces to the target capture's snap length; snaplen.py lint warns.

Snort and Suricata never run here: a fake docker on PATH (tests/test_rule_profiles.py's, with the trace read
as a real pcap) records the trace each replay container received, so the tests see which file the engine
got. The cut needs Wireshark's editcap on the host; those tests skip without it. The lint tests need no tool.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest
from helpers import REAL_SKILLS
from test_rule_profiles import FAKE_DOCKER, SID, executable, script

TEXT_ENGINES = ["snort-rule-generator", "suricata-rule-generator"]
GENERATORS = [*TEXT_ENGINES, "mmt-rule-generator"]
needs_editcap = pytest.mark.skipif(
    shutil.which("editcap") is None, reason="editcap (Wireshark) not installed"
)

READ_COUNTS = 'counts = dict(kv.split("=") for kv in open(mounts["/in/trace.pcap"]).read().split() if "=" in kv)'
READ_PCAP = """data = open(mounts["/in/trace.pcap"], "rb").read()
import struct as _s
_off, _frames, _top = 24, 0, 0
while _off + 16 <= len(data):
    _incl, _wire = _s.unpack("<II", data[_off + 8:_off + 16])
    _top = max(_top, _incl); _frames += 1; _off += 16 + _incl
with open(os.environ["FAKE_PCAP_LOG"], "a") as f:
    f.write(f"{mounts['/in/trace.pcap']} {_frames} {_top} {data[:4].hex()}\\n")
counts = {}"""
assert READ_COUNTS in FAKE_DOCKER
PCAP_DOCKER = FAKE_DOCKER.replace(READ_COUNTS, READ_PCAP)


def frames_pcap(path: Path, n: int = 3, size: int = 200) -> Path:
    """A classic pcap (little-endian, microseconds, Ethernet) of n frames of size bytes each."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i in range(n):
            frame = (
                b"\x00\x11\x22\x33\x44\x55" * 2
                + b"\x08\x00"
                + bytes([0x45])
                + bytes(size)
            )[:size]
            f.write(
                struct.pack("<IIII", 1700000000 + i, 0, len(frame), len(frame)) + frame
            )
    return path


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def pcap_env(tmp_path: Path) -> dict[str, str]:
    """test_rule_profiles.py's fake_env, with the fake docker that reads the replayed trace as a pcap."""
    bindir = tmp_path / "bin"
    executable(bindir / "docker", PCAP_DOCKER)
    for d in ("cache", "tmp"):
        (tmp_path / d).mkdir()
    return {
        **os.environ,
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "FAKE_DOCKER_LOG": str(tmp_path / "docker.log"),
        "FAKE_PCAP_LOG": str(tmp_path / "pcaps.log"),
        "SNORT_IMAGE": "fake/snort",
        "SURICATA_IMAGE": "fake/suricata",
        "SNORT_RULE_GEN_CACHE": str(tmp_path / "cache"),
        "TMPDIR": str(tmp_path / "tmp"),
    }


def replays(env: dict[str, str]) -> list[tuple[str, int, int, str]]:
    log = Path(env["FAKE_PCAP_LOG"])
    rows = (
        [line.split() for line in log.read_text().splitlines()] if log.exists() else []
    )
    return [(p, int(n), int(top), magic) for p, n, top, magic in rows]


def lab_with_pcaps(root: Path) -> Path:
    """A cyberlab lab whose out/attack.pcap and out/benign.pcap are real 200-byte-frame pcaps."""
    out = root / "out"
    verify = {}
    for name in ("attack.pcap", "benign.pcap"):
        digest = sha(frames_pcap(out / name))
        (out / (name[:-5] + ".provenance.json")).write_text(
            json.dumps(
                {
                    "trace": name,
                    "sha256": digest,
                    "origin": "lab capture",
                    "lab": root.name,
                    "frames": 3,
                }
            ),
            encoding="utf-8",
        )
        verify[name] = {"sha256": digest, "checks": [{"check": "frames", "ok": True}]}
    (out / "verify.json").write_text(json.dumps(verify), encoding="utf-8")
    return root


def run(
    skill: str, tmp_path: Path, env: dict[str, str], *args: str
) -> subprocess.CompletedProcess[str]:
    rule = tmp_path / "rules" / f"{SID}.demo.rules"
    rule.parent.mkdir(exist_ok=True)
    rule.write_text(
        f'alert tcp any any -> any 80 (msg:"demo"; flags:S; sid:{SID}; rev:1;)\n',
        encoding="utf-8",
    )
    cmd = [script(skill, "test_rule.sh"), "--rule", str(rule), "--sid", str(SID), *args]
    return subprocess.run(
        cmd, env=env, capture_output=True, text=True, check=False, cwd=tmp_path
    )


@needs_editcap
@pytest.mark.parametrize("skill", TEXT_ENGINES)
def test_snaplen_replays_a_cut_copy_and_records_it(
    tmp_path: Path, pcap_env: dict[str, str], skill: str
) -> None:
    trace = frames_pcap(tmp_path / "traces" / "frames.pcap")
    before = sha(trace)

    done = run(
        skill,
        tmp_path,
        pcap_env,
        "--extra",
        str(trace),
        "--snaplen",
        "64",
        "--evidence",
        str(tmp_path / "ev"),
    )

    assert done.returncode == 3, (
        done.stdout + done.stderr
    )  # no-lab mode, nothing failed
    ((path, frames, top, magic),) = replays(pcap_env)
    assert (
        Path(path).name == "frames.pcap"
        and "/snaplen/extra1/" in path
        and path != str(trace)
    )
    assert (frames, magic) == (3, "d4c3b2a1")  # every frame kept, still a classic pcap
    assert top <= 64
    assert sha(trace) == before  # the original is never touched
    note = [
        line
        for line in done.stdout.splitlines()
        if line.startswith(
            "NOTE snaplen   frames.pcap: cut to 64 bytes per packet (editcap -s 64), sha256 "
        )
    ]
    assert len(note) == 1, done.stdout
    summary = (tmp_path / "ev" / "summary.txt").read_text()
    assert "\nSNAPLEN 64 (editcap -s 64)\n" in summary
    (cut,) = [
        line.split() for line in summary.splitlines() if line.startswith("SHA256-CUT ")
    ]
    assert cut[1].startswith(note[0].split("sha256 ")[1][:12]) and cut[2] == str(trace)
    assert (
        f"SHA256 {before} {trace}" in summary
    )  # the original keeps its own SHA256 line


LINT_OK = 'if "-T" in argv:\n'
LINT_FAIL = (  # Snort first checks its stock config with an empty rule file: let that pass
    'if "-T" in argv and n:\n    print("ERROR: rule failed to load")\n    sys.exit(1)\n'
    + LINT_OK
)
assert LINT_OK in PCAP_DOCKER


@needs_editcap
@pytest.mark.parametrize("skill", TEXT_ENGINES)
def test_snaplen_summary_says_no_trace_was_cut_when_lint_fails(
    tmp_path: Path, pcap_env: dict[str, str], skill: str
) -> None:
    executable(tmp_path / "bin" / "docker", PCAP_DOCKER.replace(LINT_OK, LINT_FAIL, 1))
    trace = frames_pcap(tmp_path / "traces" / "frames.pcap")

    done = run(
        skill,
        tmp_path,
        pcap_env,
        "--extra",
        str(trace),
        "--snaplen",
        "64",
        "--evidence",
        str(tmp_path / "ev"),
    )

    assert done.returncode == 2, done.stdout + done.stderr
    assert replays(pcap_env) == []
    summary = (tmp_path / "ev" / "summary.txt").read_text()
    assert "\nSNAPLEN 64 (no trace cut: lint failed)\n" in summary
    assert "editcap -s 64" not in summary and "SHA256-CUT" not in summary


@needs_editcap
def test_snaplen_summary_says_no_trace_was_cut_when_the_snort_prelint_fails(
    tmp_path: Path, pcap_env: dict[str, str]
) -> None:
    rule = tmp_path / "rules" / f"{SID}.demo.rules"
    rule.parent.mkdir()
    rule.write_text(  # nocase as a separate option: the prelint fails before the engine lint
        f'alert tcp any any -> any 80 (msg:"demo"; content:"x"; nocase; sid:{SID}; rev:1;)\n',
        encoding="utf-8",
    )
    trace = frames_pcap(tmp_path / "traces" / "frames.pcap")
    cmd = [
        script("snort-rule-generator", "test_rule.sh"),
        "--rule",
        str(rule),
        "--sid",
        str(SID),
    ]
    cmd += [
        "--extra",
        str(trace),
        "--snaplen",
        "64",
        "--evidence",
        str(tmp_path / "ev"),
    ]
    done = subprocess.run(
        cmd, env=pcap_env, capture_output=True, text=True, check=False, cwd=tmp_path
    )

    assert "FAIL prelint" in done.stdout, done.stdout + done.stderr
    assert replays(pcap_env) == []
    summary = (tmp_path / "ev" / "summary.txt").read_text()
    assert "\nSNAPLEN 64 (no trace cut: lint failed)\n" in summary


@needs_editcap
@pytest.mark.parametrize("skill", TEXT_ENGINES)
def test_snaplen_summary_never_blames_the_lint_when_it_passed(
    tmp_path: Path, pcap_env: dict[str, str], skill: str
) -> None:
    done = run(
        skill, tmp_path, pcap_env, "--snaplen", "64", "--evidence", str(tmp_path / "ev")
    )  # no-lab mode, no --extra: the lint passes and there is nothing to cut

    summary = (tmp_path / "ev" / "summary.txt").read_text()
    assert "\nSNAPLEN 64 (editcap -s 64)\n" in summary, done.stdout + done.stderr
    assert "lint failed" not in summary and "SHA256-CUT" not in summary


@needs_editcap
@pytest.mark.parametrize("skill", TEXT_ENGINES)
def test_snaplen_keeps_provenance_on_the_originals(
    tmp_path: Path, pcap_env: dict[str, str], skill: str
) -> None:
    out = lab_with_pcaps(tmp_path / "lab") / "out"

    done = run(
        skill,
        tmp_path,
        pcap_env,
        "--attack",
        str(out / "attack.pcap"),
        "--benign",
        str(out / "benign.pcap"),
        "--snaplen",
        "100",
    )

    assert (
        "PASS provenance attack.pcap: lab capture" in done.stdout
        and "PASS provenance benign.pcap: lab capture" in done.stdout
    )
    assert [
        (Path(p).parent.name, Path(p).name, top <= 100)
        for p, _, top, _ in replays(pcap_env)
    ] == [
        ("attack1", "attack.pcap", True),
        ("benign1", "benign.pcap", True),
    ]
    assert "PASS benign    benign.pcap: 0 alerts for sid" in done.stdout


@pytest.mark.parametrize("skill", TEXT_ENGINES)
def test_without_snaplen_the_original_is_replayed(
    tmp_path: Path, pcap_env: dict[str, str], skill: str
) -> None:
    trace = frames_pcap(tmp_path / "traces" / "frames.pcap")

    done = run(
        skill,
        tmp_path,
        pcap_env,
        "--extra",
        str(trace),
        "--evidence",
        str(tmp_path / "ev"),
    )

    assert done.returncode == 3, done.stdout + done.stderr
    assert replays(pcap_env) == [(str(trace), 3, 200, "d4c3b2a1")]
    assert "snaplen" not in done.stdout.lower()
    assert "SNAPLEN" not in (tmp_path / "ev" / "summary.txt").read_text()


@pytest.mark.parametrize("skill", GENERATORS)
@pytest.mark.parametrize("value", ["0", "abc", "-5", "012"])
def test_snaplen_must_be_a_positive_integer(
    tmp_path: Path, pcap_env: dict[str, str], skill: str, value: str
) -> None:
    rule = tmp_path / "r.xml"
    rule.write_text(
        '<beginning><property property_id="230"/></beginning>\n', encoding="utf-8"
    )
    ident = ["--id", "230"] if skill == "mmt-rule-generator" else ["--sid", str(SID)]

    done = subprocess.run(
        [
            script(skill, "test_rule.sh"),
            "--rule",
            str(rule),
            *ident,
            "--snaplen",
            value,
        ],
        env=pcap_env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert done.returncode == 1
    assert (
        f"--snaplen must be a positive integer (the target capture's snap length in bytes), got '{value}'"
        in done.stderr
    )


def lint(engine: str, tmp_path: Path, text: str) -> list[str]:
    rule = tmp_path / ("r.xml" if engine == "mmt" else "r.rules")
    rule.write_text(text, encoding="utf-8")
    done = subprocess.run(
        [
            sys.executable,
            script("snort-rule-generator", "snaplen.py"),
            "lint",
            "--engine",
            engine,
            str(rule),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return [line.split("'")[1] for line in done.stdout.splitlines()]


def test_lint_snort_names_app_layer_and_stream_keywords_outside_strings_and_comments(
    tmp_path: Path,
) -> None:
    text = (
        "# alert tcp any any -> any 80 (http_cookie; sid:9;)\n"
        'alert tcp any any -> any 80 (msg:"http_header; ssl_state"; flow:established,only_stream; /* file_data; */ '
        'http_uri; content:"/x"; dce_iface:uuid; stream_size:server,>,10; sid:1000001; rev:1;) # js_data;\n'
        'alert http (msg:"svc"; content:"a"; sid:1000002; rev:1;)\n'
        'alert tcp any any -> any any (msg:"hdr"; flags:S; dsize:0; content:"|16 03|",offset 0,depth 2; sid:1000003; rev:1;)\n'
    )
    assert lint("snort", tmp_path, text) == [
        "flow:only_stream",
        "http_uri",
        "dce_iface",
        "stream_size",
        "alert http",
    ]


def test_lint_snort_block_comment_ends_on_end_in_any_case(tmp_path: Path) -> None:
    text = (
        "#BEGIN\n"
        "alert tcp any any -> any 80 (http_cookie; sid:9;)\n"
        "#END\n"
        "alert tcp any any -> any 80 (http_uri; sid:1000001; rev:1;)\n"
    )
    assert lint("snort", tmp_path, text) == ["http_uri"]


def test_lint_suricata_names_sticky_buffers_events_and_app_layer_headers(
    tmp_path: Path,
) -> None:
    text = (
        'alert tls any any -> any any (msg:"tls.sni"; tls.sni; content:"a"; ja3.hash; app-layer-event:tls.invalid_record; sid:1; rev:1;)\n'
        'alert tcp-stream any any -> any any (msg:"s"; content:"a"; sid:2; rev:1;)\n'
        'alert tcp any any -> any any (msg:"hdr http.uri"; flags:S; tcp.hdr; content:"|02 04|"; sid:3; rev:1;)\n'
    )
    assert lint("suricata", tmp_path, text) == [
        "alert tls",
        "tls.sni",
        "ja3.hash",
        "app-layer-event",
        "alert tcp-stream",
    ]


def test_lint_mmt_names_l7_attributes_but_never_header_attributes_or_payload_bytes(
    tmp_path: Path,
) -> None:
    text = (
        "<beginning>\n<!-- http.uri in a comment -->\n"
        '<property value="THEN" property_id="261" type_property="ATTACK" description="d">\n'
        ' <event value="COMPUTE" event_id="1" description="t" boolean_expression="((tcp.payload_len &gt; 0)&amp;&amp;(tcp.p_payload == \'ssl.x\'))"/>\n'
        ' <event value="COMPUTE" event_id="2" description="t" boolean_expression="((ip.src == ip.src.1)&amp;&amp;(http.method == \'GET\')&amp;&amp;(ssl.handshake_type == 1))"/>\n'
        "</property></beginning>\n"
    )
    assert lint("mmt", tmp_path, text) == ["http.method", "ssl.handshake_type"]


def test_snaplen_py_is_one_byte_identical_copy_per_generator() -> None:
    copies = {
        skill: (REAL_SKILLS / skill / "scripts" / "snaplen.py").read_bytes()
        for skill in GENERATORS
    }
    assert len(set(copies.values())) == 1
