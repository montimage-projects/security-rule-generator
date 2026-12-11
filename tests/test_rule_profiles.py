"""montimage-projects/cyberlab#64: test_rule.sh runs a rule under cyberlab's rule-test capture profiles.

Snort, Suricata and mmt-security never run here: a fake docker on PATH (Snort, Suricata) and fake
mmt-security binaries (MMT_SEC_REPO) read the alert count for each checksum mode from the pcap's text.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from helpers import REAL_SKILLS, REPO_ROOT

GENERATORS = ["snort-rule-generator", "suricata-rule-generator", "mmt-rule-generator"]
SID = 1000001
MMT_ID = 230

FAKE_DOCKER = r"""#!/usr/bin/env python3
# Fake docker: records its arguments; "run" acts as Snort 3 or Suricata 7 (with --entrypoint).
import os, re, sys
args = sys.argv[1:]
with open(os.environ["FAKE_DOCKER_LOG"], "a") as f:
    f.write(" ".join(args) + "\n")
if not args or args[0] != "run":
    if args[:2] == ["image", "inspect"]:
        print("sha256:0123456789abcdef")
    sys.exit(0)
mounts, i, rest, entry = {}, 1, [], "snort"
while i < len(args):
    a = args[i]
    if rest:  # after the image: the engine's own arguments
        rest.append(a)
        i += 1
    elif a == "-v":
        host, ctr = args[i + 1].split(":")[:2]
        mounts[ctr] = host
        i += 2
    elif a == "--entrypoint":
        entry = args[i + 1]
        i += 2
    elif a in ("--network", "--cap-drop", "--security-opt", "--tmpfs", "--user"):
        i += 2
    elif a.startswith("--") and not rest:
        i += 1
    else:
        rest.append(a)
        i += 1
argv = rest[1:]  # after the image
if entry == "id":
    print(1000)
    sys.exit(0)
if "-V" in argv:
    print("This is Suricata version 7.0.17 RELEASE" if entry == "suricata" else "   ,,_     -*> Snort++ <*-\n  o\"  )~   Version 3.7.3.0")
    sys.exit(0)
rules = open(mounts["/in/rules.rules"]).read()
n = len([l for l in rules.splitlines() if l.strip() and not l.lstrip().startswith("#")])
sid = (re.findall(r"sid:\s*(\d+)", rules) or ["0"])[0]
if "-T" in argv:
    if entry == "suricata":
        print(f"<Info> - {n} rules successfully loaded, 0 rules failed")
    else:
        print(f"text rules: {100 + n}")
    sys.exit(0)
mode = argv[argv.index("-k") + 1] if "-k" in argv else "auto"
counts = dict(kv.split("=") for kv in open(mounts["/in/trace.pcap"]).read().split() if "=" in kv)
alerts = int(counts.get(mode, counts.get("default", 0)))
out = mounts["/out"]
if entry == "suricata":
    with open(os.path.join(out, "eve.json"), "w") as f:
        for _ in range(alerts):
            f.write('{"event_type":"alert","alert":{"gid":1,"signature_id":%s}}\n' % sid)
    with open(os.path.join(out, "suricata.log"), "w") as f:
        f.write("<Notice> - pcap: read 1 file, 10 packets, 1000 bytes\n")
else:
    with open(os.path.join(out, "alert_json.txt"), "w") as f:
        for _ in range(alerts):
            f.write('{ "timestamp" : "x", "gid" : 1, "sid" : %s, "rev" : 1 }\n' % sid)
    print("        analyzed: 10")
"""

FAKE_CYBERLAB = r"""#!/usr/bin/env bash
# Fake cyberlab: "profile <lab> --set rule-test" copies <lab>/staged/ into <lab>/out/profiles/.
echo "$*" >> "$FAKE_CYBERLAB_LOG"
[ "$1" = profile ] && [ "$3" = --set ] && [ "$4" = rule-test ] || { echo "Error: bad call $*" >&2; exit 1; }
lab="$2"; mkdir -p "$lab/out/profiles"
[ -d "$lab/staged" ] && cp -R "$lab/staged/." "$lab/out/profiles/"
[ -f "$lab/staged.log" ] && cat "$lab/staged.log"
exit "$(cat "$lab/staged.rc" 2>/dev/null || echo 0)"
"""

FAKE_MMT = {
    "compile_rule": '#!/bin/sh\n: > "$1"\n',
    "rule_info": f'#!/bin/sh\necho "Rule id: {MMT_ID}"\necho "  - variables  1 (ip.src)"\n',
    "mmt_sec_standalone": r"""#!/bin/sh
[ "$1" = -l ] && exit 0
pcap="$2"; out="$4"
n=$(LC_ALL=C tr ' ' '\n' < "$pcap" | LC_ALL=C sed -n 's/^default=//p' | head -1)
[ -n "$n" ] || n=0
i=0; csv="$out"mmt-security-1.csv; : > "$csv"
while [ "$i" -lt "$n" ]; do echo "10,0,x,1,%d,detected" >> "$csv"; i=$((i+1)); done
""".replace("%d", str(MMT_ID)),
}


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def executable(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


SAME_ATTACK = "none=3 all=3 auto=3 default=3"
SAME_BENIGN = "none=0 all=0 auto=0 default=0"


def make_lab(root: Path, attack: str = SAME_ATTACK, benign: str = SAME_BENIGN) -> Path:
    """A cyberlab lab: out/attack.pcap and out/benign.pcap with provenance sidecars and a passing verify.json."""
    out = root / "out"
    out.mkdir(parents=True)
    verify = {}
    for name, text in (("attack.pcap", attack), ("benign.pcap", benign)):
        pcap = out / name
        pcap.write_text(text + "\n", encoding="utf-8")
        digest = sha(pcap)
        (out / (name[:-5] + ".provenance.json")).write_text(
            json.dumps(
                {
                    "trace": name,
                    "sha256": digest,
                    "origin": "lab capture",
                    "lab": root.name,
                    "frames": 10,
                }
            ),
            encoding="utf-8",
        )
        verify[name] = {"sha256": digest, "checks": [{"check": "frames", "ok": True}]}
    (out / "verify.json").write_text(json.dumps(verify), encoding="utf-8")
    return root


def profile_record(
    lab: Path,
    profile: str,
    trace: str,
    text: str,
    /,
    where: str = "out/profiles",
    **overrides: object,
) -> Path:
    """A profiled trace and its record, shaped like cyberlab capture_profile.py writes them."""
    ext = ".pcapng" if "pcapng" in profile else ".pcap"
    pdir = lab / where / profile
    pdir.mkdir(parents=True, exist_ok=True)
    dst = pdir / (trace[:-5] + ext)
    dst.write_text(text + "\n", encoding="utf-8")
    source = {
        "trace": trace,
        "sha256": sha(lab / "out" / trace),
        "origin": "lab capture",
        "frames": 10,
        "verify": "PASS (1 checks)",
    }
    record: dict[str, object] = {
        "source": source,
        "profile": profile,
        "output": dst.name,
        "format": "pcapng" if ext == ".pcapng" else "pcap",
        "linktype": 1,
        "snaplen": 65535,
        "timestamp_resolution": "us",
        "frames": 10,
        "changed": {"tcp": 8} if profile == "checksum-bad" else {},
        "sha256": sha(dst),
        "checkable_bad_checksums": 8 if profile == "checksum-bad" else 0,
        "checks": ["PASS capinfos reads 10 frames (Wireshark/tcpdump/... - pcap)"],
        "created_at": "2026-12-04T00:00:00Z",
        "cyberlab_version": "0.0.0",
        "command": "cyberlab profile <lab> --set rule-test",
    }
    for key, value in overrides.items():
        if key.startswith("source_"):
            source[key[7:]] = value
        else:
            record[key] = value
    (pdir / (trace[:-5] + ".profile.json")).write_text(
        json.dumps(record, indent=1) + "\n", encoding="utf-8"
    )
    return dst


def all_profiles(
    lab: Path,
    attack: dict[str, str] | None = None,
    benign: dict[str, str] | None = None,
    where: str = "out/profiles",
) -> None:
    for prof in ("checksum-bad", "pcapng"):
        profile_record(
            lab, prof, "attack.pcap", (attack or {}).get(prof, SAME_ATTACK), where
        )
        profile_record(
            lab, prof, "benign.pcap", (benign or {}).get(prof, SAME_BENIGN), where
        )


def check(
    profile: str,
    pcap: Path,
    log: Path | None = None,
    skill: str = "snort-rule-generator",
) -> list[str]:
    cmd = [
        sys.executable,
        "-I",
        str(REAL_SKILLS / skill / "scripts" / "rule_profiles.py"),
        "check",
        "--profile",
        profile,
        "--pcap",
        str(pcap),
    ]
    if log:
        cmd += ["--log", str(log)]
    done = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return done.stdout.splitlines()


# --------------------------------------------------------------------------- the shared helper


def test_the_helper_is_identical_in_the_three_generators() -> None:
    copies = {
        skill: (REAL_SKILLS / skill / "scripts" / "rule_profiles.py").read_bytes()
        for skill in GENERATORS
    }
    assert len(set(copies.values())) == 1
    for skill in GENERATORS:
        assert os.access(
            REAL_SKILLS / skill / "scripts" / "rule_profiles.py", os.X_OK
        ), skill


def test_a_good_record_passes_and_names_the_profiled_trace(tmp_path: Path) -> None:
    lab = make_lab(tmp_path / "lab")
    dst = profile_record(lab, "checksum-bad", "attack.pcap", "none=3")

    status, path = check("checksum-bad", lab / "out" / "attack.pcap")

    assert status.startswith(
        "PASS profile-provenance checksum-bad attack.pcap: attack.pcap, 10 frames, 8 tcp"
    )
    assert path == f"PATH {dst.resolve()}"


def test_the_pcapng_output_is_found_through_the_record(tmp_path: Path) -> None:
    lab = make_lab(tmp_path / "lab")
    dst = profile_record(lab, "pcapng", "benign.pcap", "none=0")

    status, path = check("pcapng", lab / "out" / "benign.pcap")

    assert dst.suffix == ".pcapng"
    assert status.startswith(
        "PASS profile-provenance pcapng benign.pcap: benign.pcapng"
    )
    assert path.endswith("/out/profiles/pcapng/benign.pcapng")


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        (
            {"source_sha256": "f" * 64},
            "source sha256 ffffffffffff is not the original's",
        ),
        (
            {"sha256": "e" * 64},
            "is not the record's eeeeeeeeeeee (profiled file changed)",
        ),
        (
            {"source_verify": "FAIL (1 checks)"},
            "source verify is 'FAIL (1 checks)', not PASS",
        ),
        ({"profile": "pcapng"}, "is for profile 'pcapng', not 'checksum-bad'"),
        ({"source_trace": "other.pcap"}, "profiles 'other.pcap', not 'attack.pcap'"),
        ({"output": "../attack.pcap"}, "names output '../attack.pcap'"),
        (
            {"checks": ["FAIL tshark flags 0 bad TCP/UDP checksum(s), expected 8"]},
            "cyberlab cross-check failed: FAIL tshark",
        ),
    ],
)
def test_a_record_that_does_not_match_fails_profile_provenance(
    tmp_path: Path, overrides: dict[str, object], message: str
) -> None:
    lab = make_lab(tmp_path / "lab")
    profile_record(lab, "checksum-bad", "attack.pcap", "none=3", **overrides)

    lines = check("checksum-bad", lab / "out" / "attack.pcap")

    assert len(lines) == 1, lines
    assert lines[0].startswith("FAIL profile-provenance checksum-bad attack.pcap: ")
    assert message in lines[0]


def test_a_profiled_file_changed_after_profiling_fails(tmp_path: Path) -> None:
    lab = make_lab(tmp_path / "lab")
    dst = profile_record(lab, "checksum-bad", "attack.pcap", "none=3")
    dst.write_text("tampered\n", encoding="utf-8")

    (line,) = check("checksum-bad", lab / "out" / "attack.pcap")

    assert (
        line.startswith("FAIL profile-provenance") and "profiled file changed" in line
    )


def test_a_missing_record_says_how_to_make_it(tmp_path: Path) -> None:
    lab = make_lab(tmp_path / "lab")

    (line,) = check("pcapng", lab / "out" / "attack.pcap")

    assert line.startswith(
        "FAIL profile   pcapng attack.pcap: no out/profiles/pcapng/attack.profile.json"
    )
    assert f"run 'cyberlab profile {lab.resolve()} --set rule-test attack.pcap'" in line


def test_cyberlab_reasons_from_its_log(tmp_path: Path) -> None:
    lab = make_lab(tmp_path / "lab")
    log = tmp_path / "cyberlab.log"
    log.write_text(
        "FAIL checksum-bad attack.pcap: /lab/out/attack.pcap: checksum-bad found no whole TCP or UDP segment to rewrite\n"
        "Error: out/benign.pcap has not passed its expectations (out/verify.json): run cyberlab verify first\n",
        encoding="utf-8",
    )

    (arp,) = check("checksum-bad", lab / "out" / "attack.pcap", log)
    (unverified,) = check("pcapng", lab / "out" / "benign.pcap", log)

    assert arp.startswith("NOTE profile   checksum-bad attack.pcap: not applicable")
    assert unverified.startswith(
        "FAIL profile   pcapng benign.pcap: no out/profiles/pcapng/benign.profile.json; cyberlab profile said: Error: out/benign.pcap has not passed"
    )


def find_cyberlab() -> Path | None:
    for root in (REPO_ROOT.parent / "cyberlab", REPO_ROOT.parent.parent / "cyberlab"):
        script = root / "skills" / "cyberlab" / "scripts" / "capture_profile.py"
        if script.is_file():
            return script
    return None


def tcp_pcap(path: Path) -> None:
    """One Ethernet/IPv4/TCP frame with a right TCP checksum, in classic pcap."""
    payload = b"USER anonymous\r\n"
    src, dst = bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])
    tcp = struct.pack("!HHIIBBHHH", 40000, 21, 1, 1, 0x50, 0x18, 65535, 0, 0) + payload

    def csum(data: bytes) -> int:
        data += b"\0" * (len(data) % 2)
        s = sum(struct.unpack(f"!{len(data) // 2}H", data))
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        return ~s & 0xFFFF

    tcp = (
        tcp[:16]
        + struct.pack("!H", csum(src + dst + struct.pack("!BBH", 0, 6, len(tcp)) + tcp))
        + tcp[18:]
    )
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    frame = b"\x02\0\0\0\0\x02\x02\0\0\0\0\x01\x08\x00" + ip + tcp
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    path.write_bytes(
        header + struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame
    )


@pytest.mark.skipif(
    find_cyberlab() is None, reason="no cyberlab checkout next to this repository"
)
def test_records_written_by_cyberlab_itself_pass(tmp_path: Path) -> None:
    lab = tmp_path / "lab"
    (lab / "out").mkdir(parents=True)
    pcap = lab / "out" / "attack.pcap"
    tcp_pcap(pcap)
    prov = {
        "trace": "attack.pcap",
        "sha256": sha(pcap),
        "origin": "lab capture",
        "frames": 1,
    }
    (lab / "out" / "attack.provenance.json").write_text(json.dumps(prov))
    (lab / "out" / "verify.json").write_text(
        json.dumps(
            {
                "attack.pcap": {
                    "sha256": sha(pcap),
                    "checks": [{"check": "frames", "ok": True}],
                }
            }
        )
    )
    env = {
        **os.environ,
        "PATH": "/usr/bin:/bin",
    }  # no capinfos/tshark here: the cross-checks run in cyberlab's tools image
    subprocess.run(
        [
            sys.executable,
            "-I",
            str(find_cyberlab()),
            "--lab",
            str(lab),
            "--set",
            "rule-test",
            "--trace",
            "attack.pcap",
        ],
        env=env,
        check=True,
        capture_output=True,
    )

    bad_status, _ = check("checksum-bad", pcap)
    ng_status, ng_path = check("pcapng", pcap)

    assert bad_status.startswith(
        "PASS profile-provenance checksum-bad attack.pcap: attack.pcap, 1 frames, 1 tcp"
    ), bad_status
    assert ng_status.startswith(
        "PASS profile-provenance pcapng attack.pcap: attack.pcapng"
    ), ng_status
    assert ng_path.endswith("attack.pcapng")


def classic_pcap(
    path: Path, frames: list[bytes], linktype: int = 1, cut: int | None = None
) -> None:
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)]
    for frame in frames:
        data = frame[:cut] if cut else frame
        out.append(struct.pack("<IIII", 1, 0, len(data), len(frame)) + data)
    path.write_bytes(b"".join(out))


def pcapng(path: Path, frames: list[bytes], linktype: int = 1) -> None:
    def block(btype: int, body: bytes) -> bytes:
        body += b"\0" * (-len(body) % 4)
        return (
            struct.pack("<II", btype, 12 + len(body))
            + body
            + struct.pack("<I", 12 + len(body))
        )

    out = [
        block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)),
        block(1, struct.pack("<HHI", linktype, 0, 65535)),
    ]
    out += [
        block(6, struct.pack("<IIIII", 0, 0, 0, len(f), len(f)) + f) for f in frames
    ]
    path.write_bytes(b"".join(out))


ARP = (
    b"\xff" * 6
    + b"\x02\0\0\0\0\x01\x08\x06"
    + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
    + b"\x02\0\0\0\0\x01"
    + bytes([10, 0, 0, 1])
    + b"\0" * 6
    + bytes([10, 0, 0, 2])
)


def tcp_frame(tmp_path: Path) -> bytes:
    p = tmp_path / "one-tcp.pcap"
    tcp_pcap(p)
    return p.read_bytes()[40:]


def lab_with_trace(tmp_path: Path, write: Callable[[Path], None]) -> Path:
    lab = make_lab(tmp_path / "lab")
    write(lab / "out" / "attack.pcap")
    return lab


@pytest.mark.parametrize("fmt", ["pcap", "pcapng"])
def test_without_a_log_an_arp_only_trace_is_a_note(tmp_path: Path, fmt: str) -> None:
    lab = lab_with_trace(
        tmp_path, lambda p: (classic_pcap if fmt == "pcap" else pcapng)(p, [ARP, ARP])
    )

    (line,) = check("checksum-bad", lab / "out" / "attack.pcap")
    (ng,) = check("pcapng", lab / "out" / "attack.pcap")

    assert line.startswith(
        "NOTE profile   checksum-bad attack.pcap: not applicable, the trace has no whole"
    )
    assert ng.startswith(
        "FAIL profile   pcapng attack.pcap: no out/profiles/pcapng/attack.profile.json"
    )  # pcapng always applies


def test_without_a_log_fragments_and_cut_frames_are_not_rewritable(
    tmp_path: Path,
) -> None:
    frame = tcp_frame(tmp_path)
    fragment = (
        frame[:20] + struct.pack("!H", 0x2000) + frame[22:]
    )  # IPv4 more-fragments flag
    lab = lab_with_trace(tmp_path, lambda p: classic_pcap(p, [fragment]))
    (frag,) = check("checksum-bad", lab / "out" / "attack.pcap")
    classic_pcap(lab / "out" / "attack.pcap", [frame], cut=40)
    (cut,) = check("checksum-bad", lab / "out" / "attack.pcap")

    assert frag.startswith("NOTE profile   checksum-bad attack.pcap: not applicable")
    assert cut.startswith("NOTE profile   checksum-bad attack.pcap: not applicable")


@pytest.mark.parametrize("fmt", ["pcap", "pcapng", "raw-ip"])
def test_without_a_log_a_tcp_trace_with_no_record_fails(
    tmp_path: Path, fmt: str
) -> None:
    frame = tcp_frame(tmp_path)
    writers = {
        "pcap": lambda p: classic_pcap(p, [ARP, frame]),
        "pcapng": lambda p: pcapng(p, [ARP, frame]),
        "raw-ip": lambda p: classic_pcap(p, [frame[14:]], linktype=101),
    }
    lab = lab_with_trace(tmp_path, writers[fmt])

    (line,) = check("checksum-bad", lab / "out" / "attack.pcap")

    assert line.startswith(
        "FAIL profile   checksum-bad attack.pcap: no out/profiles/checksum-bad/attack.profile.json"
    )
    assert "--set rule-test attack.pcap" in line


@pytest.mark.parametrize("linktype", [0, 276])
def test_an_unsupported_link_type_is_not_judged_and_fails(
    tmp_path: Path, linktype: int
) -> None:
    frame = tcp_frame(tmp_path)
    lab = lab_with_trace(
        tmp_path, lambda p: classic_pcap(p, [frame[14:]], linktype=linktype)
    )
    log = tmp_path / "cyberlab.log"
    log.write_text(
        f"FAIL checksum-bad attack.pcap: /lab/out/attack.pcap: checksum-bad supports Ethernet, Linux cooked and raw IP link types (got {linktype})\n"
    )

    (plain,) = check("checksum-bad", lab / "out" / "attack.pcap")
    (logged,) = check("checksum-bad", lab / "out" / "attack.pcap", log)

    assert plain.startswith(
        "FAIL profile   checksum-bad attack.pcap: no out/profiles/checksum-bad/attack.profile.json; run 'cyberlab profile"
    )
    assert logged.startswith(
        "FAIL profile   checksum-bad attack.pcap: no out/profiles/checksum-bad/attack.profile.json; cyberlab profile said:"
    )
    assert f"link types (got {linktype})" in logged


@pytest.mark.parametrize(
    "damage", ["header-only", "incl-past-eof", "partial-record-header"]
)
def test_an_empty_or_corrupt_trace_is_not_judged_and_fails(
    tmp_path: Path, damage: str
) -> None:
    def write(p: Path) -> None:
        if damage == "header-only":
            classic_pcap(p, [])
        elif damage == "incl-past-eof":
            classic_pcap(p, [ARP])
            raw = bytearray(p.read_bytes())
            raw[24 + 8 : 24 + 12] = struct.pack("<I", 0xFFFFFFFF)
            p.write_bytes(bytes(raw))
        else:
            classic_pcap(p, [ARP])
            p.write_bytes(p.read_bytes() + b"\0" * 7)

    lab = lab_with_trace(tmp_path, write)

    (line,) = check("checksum-bad", lab / "out" / "attack.pcap")

    assert line.startswith(
        "FAIL profile   checksum-bad attack.pcap: no out/profiles/checksum-bad/attack.profile.json"
    )


def test_an_arp_only_pcapng_cut_short_is_not_judged(tmp_path: Path) -> None:
    lab = lab_with_trace(tmp_path, lambda p: pcapng(p, [ARP]))
    p = lab / "out" / "attack.pcap"
    p.write_bytes(p.read_bytes()[:-6])

    (line,) = check("checksum-bad", p)

    assert line.startswith(
        "FAIL profile   checksum-bad attack.pcap: no out/profiles/checksum-bad/attack.profile.json"
    )


def test_mmt_arp_only_trace_profiled_ahead_gets_a_note_not_a_fail(
    tmp_path: Path, fake_env: dict[str, str]
) -> None:
    """The documented mmt flow: cyberlab profile on the host, then test_rule.sh --profiles without --cyberlab."""
    lab = make_lab(tmp_path / "lab")
    for name, count in (("attack.pcap", 3), ("benign.pcap", 0)):
        pcap = lab / "out" / name
        # the fake engine reads its alert count from the file's text: carry it in a non-IP frame
        marker = (
            b"\xff" * 6 + b"\x02\0\0\0\0\x01\x88\xb5" + f" default={count} ".encode()
        )
        classic_pcap(pcap, [ARP, ARP, marker])
        prov = json.loads((lab / "out" / (name[:-5] + ".provenance.json")).read_text())
        prov["sha256"] = sha(pcap)
        (lab / "out" / (name[:-5] + ".provenance.json")).write_text(json.dumps(prov))
    for name in ("attack.pcap", "benign.pcap"):
        profile_record(
            lab, "pcapng", name, "default=3" if name == "attack.pcap" else "default=0"
        )

    done = run_test_rule(
        "mmt-rule-generator", tmp_path, fake_env, lab, "--profiles", "rule-test"
    )

    assert done.returncode == 0, done.stdout + done.stderr
    notes = [
        line for line in lines_of(done, "NOTE profile") if "not applicable" in line
    ]
    assert len(notes) == 2
    assert not lines_of(done, "FAIL")


# --------------------------------------------------------------------------- snort.sh / suricata.sh --checksum


@pytest.fixture
def fake_env(tmp_path: Path) -> dict[str, str]:
    bindir = tmp_path / "bin"
    executable(bindir / "docker", FAKE_DOCKER)
    executable(bindir / "cyberlab", FAKE_CYBERLAB)
    cache = tmp_path / "cache"
    cache.mkdir()
    tmp = tmp_path / "tmp"
    tmp.mkdir()
    return {
        **os.environ,
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "FAKE_DOCKER_LOG": str(tmp_path / "docker.log"),
        "FAKE_CYBERLAB_LOG": str(tmp_path / "cyberlab.log"),
        "SNORT_IMAGE": "fake/snort",
        "SURICATA_IMAGE": "fake/suricata",
        "SNORT_RULE_GEN_CACHE": str(cache),
        "TMPDIR": str(tmp),
    }


def runs(env: dict[str, str]) -> list[str]:
    log = Path(env["FAKE_DOCKER_LOG"])
    lines = log.read_text().splitlines() if log.exists() else []
    return [line for line in lines if "/in/trace.pcap" in line]


def script(skill: str, name: str) -> str:
    return str(REAL_SKILLS / skill / "scripts" / name)


def rule_file(tmp_path: Path) -> Path:
    rule = tmp_path / "rules" / f"{SID}.demo.rules"
    rule.parent.mkdir(exist_ok=True)
    rule.write_text(
        f'alert tcp any any -> any 21 (msg:"demo"; content:"USER"; sid:{SID}; rev:1;)\n',
        encoding="utf-8",
    )
    return rule


@pytest.mark.parametrize(
    ("skill", "engine", "mode", "expected"),
    [
        ("snort-rule-generator", "snort.sh", None, "-k none"),
        ("snort-rule-generator", "snort.sh", "all", "-k all"),
        ("snort-rule-generator", "snort.sh", "noudp", "-k noudp"),
        ("suricata-rule-generator", "suricata.sh", None, "-k none"),
        ("suricata-rule-generator", "suricata.sh", "all", "-k all"),
        ("suricata-rule-generator", "suricata.sh", "auto", None),
    ],
)
def test_replay_passes_the_checksum_mode_to_the_engine(
    tmp_path: Path,
    fake_env: dict[str, str],
    skill: str,
    engine: str,
    mode: str | None,
    expected: str | None,
) -> None:
    pcap = tmp_path / "t.pcap"
    pcap.write_text("default=1\n")
    cmd = [
        script(skill, engine),
        "replay",
        "--rules",
        str(rule_file(tmp_path)),
        "--pcap",
        str(pcap),
        "--out",
        str(tmp_path / "o"),
    ]
    if mode:
        cmd += ["--checksum", mode]

    done = subprocess.run(
        cmd, env=fake_env, capture_output=True, text=True, check=False
    )

    assert done.returncode == 0, done.stdout + done.stderr
    assert "PASS runtime" in done.stdout
    (run,) = runs(fake_env)
    if expected:
        assert f" {expected} " in run
    else:
        assert " -k " not in run


@pytest.mark.parametrize(
    ("skill", "engine", "bad"),
    [
        ("snort-rule-generator", "snort.sh", "auto"),
        ("suricata-rule-generator", "suricata.sh", "noip"),
    ],
)
def test_replay_rejects_an_unknown_checksum_mode(
    tmp_path: Path, fake_env: dict[str, str], skill: str, engine: str, bad: str
) -> None:
    pcap = tmp_path / "t.pcap"
    pcap.write_text("default=1\n")
    cmd = [
        script(skill, engine),
        "replay",
        "--rules",
        str(rule_file(tmp_path)),
        "--pcap",
        str(pcap),
        "--out",
        str(tmp_path / "o"),
        "--checksum",
        bad,
    ]

    done = subprocess.run(
        cmd, env=fake_env, capture_output=True, text=True, check=False
    )

    assert done.returncode == 1
    assert "--checksum must be" in done.stderr
    assert runs(fake_env) == []


def test_suricata_lint_refuses_a_checksum_mode(
    tmp_path: Path, fake_env: dict[str, str]
) -> None:
    cmd = [
        script("suricata-rule-generator", "suricata.sh"),
        "lint",
        "--rules",
        str(rule_file(tmp_path)),
        "--checksum",
        "all",
    ]

    done = subprocess.run(
        cmd, env=fake_env, capture_output=True, text=True, check=False
    )

    assert done.returncode == 1
    assert "--checksum applies to replay only" in done.stderr


# --------------------------------------------------------------------------- test_rule.sh --profiles


ENGINES = {
    "snort-rule-generator": ("all", "default(-k all)"),
    "suricata-rule-generator": ("auto", "default(checksum-checks auto)"),
}
SNORT_SURICATA = list(ENGINES)


def run_test_rule(
    skill: str, tmp_path: Path, env: dict[str, str], lab: Path, *extra: str
) -> subprocess.CompletedProcess[str]:
    out = lab / "out"
    if skill == "mmt-rule-generator":
        rule = tmp_path / "rules" / f"{MMT_ID}.demo.xml"
        rule.parent.mkdir(exist_ok=True)
        rule.write_text(
            f'<beginning><property property_id="{MMT_ID}" type_property="ATTACK"/></beginning>\n',
            encoding="utf-8",
        )
        repo = tmp_path / "mmt-security"
        for name, text in FAKE_MMT.items():
            executable(repo / name, text)
        env = {**env, "MMT_SEC_REPO": str(repo)}
        cmd = [script(skill, "test_rule.sh"), "--rule", str(rule), "--id", str(MMT_ID)]
    else:
        cmd = [
            script(skill, "test_rule.sh"),
            "--rule",
            str(rule_file(tmp_path)),
            "--sid",
            str(SID),
        ]
    cmd += [
        "--attack",
        str(out / "attack.pcap"),
        "--benign",
        str(out / "benign.pcap"),
        *extra,
    ]
    return subprocess.run(
        cmd, env=env, capture_output=True, text=True, check=False, cwd=tmp_path
    )


def lines_of(done: subprocess.CompletedProcess[str], prefix: str) -> list[str]:
    return [line for line in done.stdout.splitlines() if line.startswith(prefix)]


@pytest.mark.parametrize("skill", GENERATORS)
def test_profiles_takes_only_rule_test(
    tmp_path: Path, fake_env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab")

    done = run_test_rule(skill, tmp_path, fake_env, lab, "--profiles", "snaplen-200")

    assert done.returncode == 1
    assert "--profiles takes 'rule-test'" in done.stderr


@pytest.mark.parametrize("skill", GENERATORS)
def test_profiles_needs_traces_in_a_lab_out_dir(
    tmp_path: Path, fake_env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab")
    elsewhere = tmp_path / "traces"
    shutil.copytree(lab / "out", elsewhere)

    done = run_test_rule(
        skill,
        tmp_path,
        fake_env,
        lab,
        "--profiles",
        "rule-test",
        "--benign",
        str(elsewhere / "benign.pcap"),
    )

    assert done.returncode == 1
    assert "is not in a cyberlab lab's out/ dir" in done.stderr


@pytest.mark.parametrize("skill", SNORT_SURICATA)
def test_profiles_without_lab_traces_is_a_usage_error(
    tmp_path: Path, fake_env: dict[str, str], skill: str
) -> None:
    cmd = [
        script(skill, "test_rule.sh"),
        "--rule",
        str(rule_file(tmp_path)),
        "--sid",
        str(SID),
        "--profiles",
        "rule-test",
    ]

    done = subprocess.run(
        cmd, env=fake_env, capture_output=True, text=True, check=False
    )

    assert done.returncode == 1
    assert "--profiles needs --attack and --benign" in done.stderr


@pytest.mark.parametrize("skill", GENERATORS)
def test_cyberlab_without_profiles_is_a_usage_error(
    tmp_path: Path, fake_env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab")

    done = run_test_rule(
        skill, tmp_path, fake_env, lab, "--cyberlab", str(tmp_path / "bin")
    )

    assert done.returncode == 1
    assert "--cyberlab is used only with --profiles" in done.stderr


@pytest.mark.parametrize("skill", SNORT_SURICATA)
def test_without_profiles_nothing_changes(
    tmp_path: Path, fake_env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab")

    done = run_test_rule(skill, tmp_path, fake_env, lab)

    assert done.returncode == 0, done.stdout + done.stderr
    assert not lines_of(done, "PASS profile") and not lines_of(done, "NOTE profile")
    assert len(runs(fake_env)) == 2
    assert all(" -k none " in run for run in runs(fake_env))


@pytest.mark.parametrize("skill", SNORT_SURICATA)
def test_same_verdicts_under_both_profiles_pass(
    tmp_path: Path, fake_env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab")
    all_profiles(lab)
    default, label = ENGINES[skill]
    evidence = tmp_path / "evidence"

    done = run_test_rule(
        skill,
        tmp_path,
        fake_env,
        lab,
        "--profiles",
        "rule-test",
        "--evidence",
        str(evidence),
    )

    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.rstrip().endswith("RESULT PASS")
    assert len(lines_of(done, "PASS profile-provenance")) == 4
    # 2 originals in the default mode + 2 profiles x 2 traces x 2 modes
    assert len(lines_of(done, "PASS profile ")) == 2 + 8
    assert (
        f"PASS profile   pcapng/attack.pcapng {label}: 3 alert(s) for sid {SID}, same verdict as the original (>= 1 alert(s))"
        in done.stdout
    )
    assert (
        f"PASS profile   checksum-bad/benign.pcap -k none: 0 alert(s) for sid {SID}, same verdict as the original (0 alerts)"
        in done.stdout
    )
    profiled = [run for run in runs(fake_env) if "/profiles/" in run]
    assert len(profiled) == 8
    assert sum(" -k none " in run for run in profiled) == 4
    if default == "all":
        assert sum(" -k all " in run for run in profiled) == 4
    else:
        assert sum(" -k " not in run for run in profiled) == 4
    summary = (evidence / "summary.txt").read_text()
    assert "PASS profile-provenance pcapng attack.pcap" in summary
    assert "/out/profiles/pcapng/attack.pcapng" in summary  # its SHA256 line
    assert (evidence / f"attack1_attack_pcapng_{default}.alerts.json").is_file()
    assert (evidence / "attack1_attack_checksum-bad_none.alerts.json").is_file()
    assert (evidence / f"benign1_benign_original_{default}.alerts.json").is_file()


@pytest.mark.parametrize("skill", SNORT_SURICATA)
def test_a_default_mode_miss_on_checksum_bad_is_a_note_with_the_flag(
    tmp_path: Path, fake_env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab")
    all_profiles(lab, attack={"checksum-bad": "none=3 all=0 auto=0"})
    _, label = ENGINES[skill]

    done = run_test_rule(skill, tmp_path, fake_env, lab, "--profiles", "rule-test")

    assert done.returncode == 0, done.stdout + done.stderr
    (note,) = [
        line
        for line in lines_of(done, "NOTE profile")
        if "checksum-bad/attack.pcap" in line
    ]
    assert note.startswith(
        f"NOTE profile   checksum-bad/attack.pcap {label}: 0 alert(s) for sid {SID} where the original gave >= 1 alert(s) in the same mode"
    )
    assert "-k none" in note
    assert "PASS profile   checksum-bad/attack.pcap -k none: 3 alert(s)" in done.stdout


@pytest.mark.parametrize("skill", SNORT_SURICATA)
@pytest.mark.parametrize("prof", ["checksum-bad", "pcapng"])
def test_a_miss_with_checks_off_fails(
    tmp_path: Path, fake_env: dict[str, str], skill: str, prof: str
) -> None:
    lab = make_lab(tmp_path / "lab")
    all_profiles(lab, attack={prof: "none=0 all=0 auto=0"})
    ext = ".pcapng" if prof == "pcapng" else ".pcap"

    done = run_test_rule(skill, tmp_path, fake_env, lab, "--profiles", "rule-test")

    assert done.returncode == 2
    (failed,) = lines_of(done, "FAIL profile")
    assert failed.startswith(
        f"FAIL profile   {prof}/attack{ext} -k none: 0 alert(s) for sid {SID} where the original gave >= 1 alert(s)"
    )
    assert done.stdout.rstrip().endswith("RESULT FAIL")


@pytest.mark.parametrize("skill", SNORT_SURICATA)
def test_a_false_positive_on_a_profile_fails(
    tmp_path: Path, fake_env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab")
    all_profiles(lab, benign={"pcapng": "none=2 all=2 auto=2"})

    done = run_test_rule(skill, tmp_path, fake_env, lab, "--profiles", "rule-test")

    assert done.returncode == 2
    assert any(
        line.startswith("FAIL profile   pcapng/benign.pcapng -k none: 2 alert(s)")
        for line in lines_of(done, "FAIL profile")
    )


@pytest.mark.parametrize("skill", SNORT_SURICATA)
def test_an_original_that_fails_default_checksums_is_noted_and_compared_like_with_like(
    tmp_path: Path, fake_env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab", attack="none=3 all=0 auto=0")
    all_profiles(
        lab,
        attack={"checksum-bad": "none=3 all=0 auto=0", "pcapng": "none=3 all=0 auto=0"},
    )
    _, label = ENGINES[skill]

    done = run_test_rule(skill, tmp_path, fake_env, lab, "--profiles", "rule-test")

    assert done.returncode == 0, done.stdout + done.stderr
    assert any(
        line.startswith(f"NOTE profile   original {label} attack.pcap: 0 alert(s)")
        for line in lines_of(done, "NOTE profile")
    )
    assert (
        f"PASS profile   pcapng/attack.pcapng {label}: 0 alert(s) for sid {SID}, same verdict as the original (< 1 alert(s))"
        in done.stdout
    )


@pytest.mark.parametrize("skill", GENERATORS)
def test_missing_profiled_traces_fail_with_the_command_to_run(
    tmp_path: Path, fake_env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab")

    done = run_test_rule(skill, tmp_path, fake_env, lab, "--profiles", "rule-test")

    assert done.returncode == 2
    missing = lines_of(done, "FAIL profile ")
    assert len(missing) == 4
    assert all("--set rule-test" in line for line in missing)
    assert not [run for run in runs(fake_env) if "/profiles/" in run]


@pytest.mark.parametrize("skill", GENERATORS)
def test_a_bad_record_fails_and_its_trace_is_not_replayed(
    tmp_path: Path, fake_env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab")
    all_profiles(lab)
    profile_record(lab, "pcapng", "attack.pcap", SAME_ATTACK, source_sha256="0" * 64)

    done = run_test_rule(skill, tmp_path, fake_env, lab, "--profiles", "rule-test")

    assert done.returncode == 2
    (failed,) = lines_of(done, "FAIL profile-provenance")
    assert failed.startswith(
        "FAIL profile-provenance pcapng attack.pcap: source sha256 000000000000"
    )
    assert "pcapng/attack.pcapng" not in "\n".join(lines_of(done, "PASS profile "))


@pytest.mark.parametrize("skill", GENERATORS)
def test_cyberlab_profiles_each_lab_once(
    tmp_path: Path, fake_env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab")
    all_profiles(lab, where="staged")

    done = run_test_rule(
        skill,
        tmp_path,
        fake_env,
        lab,
        "--profiles",
        "rule-test",
        "--cyberlab",
        str(tmp_path / "bin"),
    )

    assert done.returncode == 0, done.stdout + done.stderr
    assert Path(fake_env["FAKE_CYBERLAB_LOG"]).read_text().splitlines() == [
        f"profile {lab.resolve()} --set rule-test attack.pcap benign.pcap"
    ]
    assert (
        f"PASS profile   cyberlab profile {lab.resolve()} --set rule-test attack.pcap benign.pcap: RESULT PASS"
        in done.stdout
    )
    assert len(lines_of(done, "PASS profile-provenance")) == 4


@pytest.mark.parametrize("skill", GENERATORS)
def test_cyberlab_profiles_only_the_given_traces_of_each_lab(
    tmp_path: Path, fake_env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab")
    noise = make_lab(tmp_path / "benign-noise")
    (noise / "out" / "benign.pcap").rename(noise / "out" / "dns.pcap")
    (noise / "out" / "benign.provenance.json").unlink()
    (noise / "out" / "dns.provenance.json").write_text(
        json.dumps(
            {
                "trace": "dns.pcap",
                "sha256": sha(noise / "out" / "dns.pcap"),
                "origin": "lab capture",
                "frames": 10,
            }
        )
    )
    verify = json.loads((noise / "out" / "verify.json").read_text())
    verify["dns.pcap"] = verify.pop("benign.pcap")
    (noise / "out" / "verify.json").write_text(json.dumps(verify))
    all_profiles(lab, where="staged")
    for prof in ("checksum-bad", "pcapng"):
        profile_record(noise, prof, "dns.pcap", SAME_BENIGN, where="staged")

    done = run_test_rule(
        skill,
        tmp_path,
        fake_env,
        lab,
        "--benign",
        str(noise / "out" / "dns.pcap"),
        "--profiles",
        "rule-test",
        "--cyberlab",
        str(tmp_path / "bin"),
    )

    assert done.returncode == 0, done.stdout + done.stderr
    assert Path(fake_env["FAKE_CYBERLAB_LOG"]).read_text().splitlines() == [
        f"profile {lab.resolve()} --set rule-test attack.pcap benign.pcap",
        f"profile {noise.resolve()} --set rule-test dns.pcap",
    ]
    assert len(lines_of(done, "PASS profile-provenance")) == 6


@pytest.mark.parametrize("skill", GENERATORS)
def test_a_trace_cyberlab_cannot_rewrite_is_a_note(
    tmp_path: Path, fake_env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab")
    all_profiles(lab, where="staged")
    shutil.rmtree(lab / "staged" / "checksum-bad")
    profile_record(lab, "checksum-bad", "benign.pcap", SAME_BENIGN, where="staged")
    (lab / "staged.log").write_text(
        "FAIL checksum-bad attack.pcap: /lab/out/attack.pcap: checksum-bad found no whole TCP or UDP segment to rewrite\n"
        "RESULT FAIL capture profiles (1 failed)\n"
    )
    (lab / "staged.rc").write_text("2\n")

    done = run_test_rule(
        skill,
        tmp_path,
        fake_env,
        lab,
        "--profiles",
        "rule-test",
        "--cyberlab",
        str(tmp_path / "bin"),
    )

    assert done.returncode == 0, done.stdout + done.stderr
    notes = lines_of(done, "NOTE profile")
    assert any("exit 2, some traces not profiled" in line for line in notes)
    assert any(
        line.startswith("NOTE profile   checksum-bad attack.pcap: not applicable")
        for line in notes
    )


@pytest.mark.parametrize("skill", GENERATORS)
def test_a_broken_cyberlab_is_an_environment_error(
    tmp_path: Path, fake_env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab")
    (lab / "staged.rc").write_text("1\n")

    done = run_test_rule(
        skill,
        tmp_path,
        fake_env,
        lab,
        "--profiles",
        "rule-test",
        "--cyberlab",
        str(tmp_path / "bin"),
    )

    assert done.returncode == 1
    assert "cyberlab profile" in done.stderr and "failed (exit 1)" in done.stderr


# --------------------------------------------------------------------------- mmt: one run per profile


def test_mmt_same_verdicts_pass_and_say_there_is_no_checksum_switch(
    tmp_path: Path, fake_env: dict[str, str]
) -> None:
    lab = make_lab(tmp_path / "lab")
    all_profiles(lab)

    done = run_test_rule(
        "mmt-rule-generator", tmp_path, fake_env, lab, "--profiles", "rule-test"
    )

    assert done.returncode == 0, done.stdout + done.stderr
    assert any("no checksum switch" in line for line in lines_of(done, "NOTE profile"))
    assert len(lines_of(done, "PASS profile ")) == 4
    assert (
        f"PASS profile   pcapng/attack.pcapng: 3 alert(s) for rule {MMT_ID}, same verdict as the original (>= 1 alert(s))"
        in done.stdout
    )
    assert done.stdout.rstrip().endswith("RESULT PASS")


def test_mmt_checksum_bad_difference_is_a_note_and_pcapng_difference_fails(
    tmp_path: Path, fake_env: dict[str, str]
) -> None:
    lab = make_lab(tmp_path / "lab")
    all_profiles(lab, attack={"checksum-bad": "default=0", "pcapng": "default=0"})

    done = run_test_rule(
        "mmt-rule-generator", tmp_path, fake_env, lab, "--profiles", "rule-test"
    )

    assert done.returncode == 2
    assert any(
        line.startswith(
            f"NOTE profile   checksum-bad/attack.pcap: 0 alert(s) for rule {MMT_ID} where the original gave >= 1 alert(s)"
        )
        for line in lines_of(done, "NOTE profile")
    )
    (failed,) = lines_of(done, "FAIL profile")
    assert (
        failed.startswith(
            f"FAIL profile   pcapng/attack.pcapng: 0 alert(s) for rule {MMT_ID}"
        )
        and "pcapng reader" in failed
    )
