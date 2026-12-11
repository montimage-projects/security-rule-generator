"""#133: test_rule.sh tests several alerting rules of one file in one replay per trace (Snort, Suricata, MMT).

The engines never run: a fake docker (Snort, Suricata) and fake mmt-security binaries read the alert count of
each sid or property id from the pcap's text ("1000001=3 1000002=0").
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from helpers import REAL_SKILLS
from test_rule_profiles import FAKE_CYBERLAB, all_profiles, executable, make_lab, script

A, B, H = 1000001, 1000002, 1000009
IDA, IDB = 230, 231
HELPER = {
    "snort-rule-generator": "flowbits:noalert",
    "suricata-rule-generator": "noalert",
}

FAKE_DOCKER = r"""#!/usr/bin/env python3
# Fake docker: "run" acts as Snort 3 or Suricata 7 and alerts per sid from the pcap's "sid=n" tokens.
import os, re, sys
args = sys.argv[1:]
with open(os.environ["FAKE_DOCKER_LOG"], "a") as f:
    f.write(" ".join(args) + "\n")
if not args or args[0] != "run":
    sys.exit(0)
mounts, i, rest, entry = {}, 1, [], "snort"
while i < len(args):
    a = args[i]
    if rest:
        rest.append(a); i += 1
    elif a == "-v":
        host, ctr = args[i + 1].split(":")[:2]; mounts[ctr] = host; i += 2
    elif a == "--entrypoint":
        entry = args[i + 1]; i += 2
    elif a in ("--network", "--cap-drop", "--security-opt", "--tmpfs", "--user"):
        i += 2
    elif a.startswith("--"):
        i += 1
    else:
        rest.append(a); i += 1
argv = rest[1:]
if entry == "id":
    print(1000); sys.exit(0)
if "-V" in argv:
    print("This is Suricata version 7.0.17 RELEASE" if entry == "suricata" else "Version 3.7.3.0"); sys.exit(0)
rules = open(mounts["/in/rules.rules"]).read()
lines = [l for l in rules.splitlines() if l.strip() and not l.lstrip().startswith("#")]
if "-T" in argv:
    print(f"<Info> - {len(lines)} rules successfully loaded, 0 rules failed" if entry == "suricata" else f"text rules: {100 + len(lines)}")
    sys.exit(0)
counts = dict(kv.split("=") for kv in open(mounts["/in/trace.pcap"]).read().split() if "=" in kv)
alerting = [re.search(r"sid:\s*(\d+)", l).group(1) for l in lines if "noalert" not in l]
out = mounts["/out"]
rows = [s for s in alerting for _ in range(int(counts.get(s, 0)))]
if entry == "suricata":
    with open(os.path.join(out, "eve.json"), "w") as f:
        for s in rows:
            f.write('{"event_type":"alert","alert":{"gid":1,"signature_id":%s}}\n' % s)
    with open(os.path.join(out, "suricata.log"), "w") as f:
        f.write("<Notice> - pcap: read 1 file, 10 packets, 1000 bytes\n")
else:
    with open(os.path.join(out, "alert_json.txt"), "w") as f:
        for s in rows:
            f.write('{ "timestamp" : "x", "gid" : 1, "sid" : %s, "rev" : 1 }\n' % s)
    print("        analyzed: 10")
"""

FAKE_MMT = {
    "compile_rule": '#!/bin/sh\n: > "$1"\n',
    "rule_info": f'#!/bin/sh\nfor i in {IDA} {IDB}; do echo "Rule id: $i"; echo "  - variables  1 (ip.src)"; done\n',
    "mmt_sec_standalone": r"""#!/bin/sh
[ "$1" = -l ] && exit 0
pcap="$2"; out="$4"; csv="$out"mmt-security-1.csv; : > "$csv"
for kv in $(cat "$pcap"); do
  id="${kv%%=*}"; n="${kv#*=}"; i=0
  case "$id" in *[!0-9]*|'') continue;; esac
  while [ "$i" -lt "$n" ]; do echo "10,0,x,1,$id,detected" >> "$csv"; i=$((i+1)); done
done
""",
}


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    bindir = tmp_path / "bin"
    executable(bindir / "docker", FAKE_DOCKER)
    executable(bindir / "cyberlab", FAKE_CYBERLAB)
    for d in ("cache", "tmp"):
        (tmp_path / d).mkdir()
    return {
        **{k: v for k, v in os.environ.items() if not k.startswith("SRG_")},
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "FAKE_DOCKER_LOG": str(tmp_path / "docker.log"),
        "FAKE_CYBERLAB_LOG": str(tmp_path / "cyberlab.log"),
        "SNORT_IMAGE": "fake/snort",
        "SURICATA_IMAGE": "fake/suricata",
        "SNORT_RULE_GEN_CACHE": str(tmp_path / "cache"),
        "TMPDIR": str(tmp_path / "tmp"),
    }


def rules(tmp_path: Path, skill: str, *, extra_alerting: bool = False) -> Path:
    """Two alerting rules sharing a file with a noalert helper, as in the US26 batch-3 files."""
    noalert = "flowbits:noalert;" if skill == "snort-rule-generator" else "noalert;"
    text = (
        f'alert tcp any any -> any 445 (msg:"helper"; flowbits:set,b; {noalert} sid:{H}; rev:1;)\n'
        f'alert tcp any any -> any 445 (msg:"a"; flowbits:isset,b; sid:{A}; rev:1;)\n'
        f'alert tcp any any -> any 445 (msg:"b"; content:"x"; sid:{B}; rev:1;)\n'
    )
    if extra_alerting:
        text += 'alert tcp any any -> any 445 (msg:"c"; sid:1000003; rev:1;)\n'
    path = tmp_path / "rules" / f"{A}.combined.rules"
    path.parent.mkdir(exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def lab(tmp_path: Path, attack: str, benign: str, name: str = "lab") -> Path:
    return make_lab(tmp_path / name, attack=attack, benign=benign)


def run(
    skill: str,
    tmp_path: Path,
    env: dict[str, str],
    *args: str,
    rule: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    if skill == "mmt-rule-generator":
        repo = tmp_path / "mmt-security"
        for name, text in FAKE_MMT.items():
            executable(repo / name, text)
        env = {**env, "MMT_SEC_REPO": str(repo)}
        rule = rule or xml(tmp_path)
    else:
        rule = rule or rules(tmp_path, skill)
    cmd = [script(skill, "test_rule.sh"), "--rule", str(rule), *args]
    return subprocess.run(
        cmd, env=env, capture_output=True, text=True, check=False, cwd=tmp_path
    )


def xml(tmp_path: Path) -> Path:
    path = tmp_path / "rules" / f"{IDA}.tag.xml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(
        f'<beginning><property property_id="{IDA}"/><property property_id="{IDB}"/></beginning>\n',
        encoding="utf-8",
    )
    return path


def lines(done: subprocess.CompletedProcess[str], prefix: str) -> list[str]:
    return [l for l in done.stdout.splitlines() if l.startswith(prefix)]


def replays(env: dict[str, str]) -> list[str]:
    return [
        l
        for l in Path(env["FAKE_DOCKER_LOG"]).read_text().splitlines()
        if "/in/trace.pcap" in l
    ]


SNORT_SURICATA = ["snort-rule-generator", "suricata-rule-generator"]


@pytest.mark.parametrize("skill", SNORT_SURICATA)
@pytest.mark.parametrize(
    "form", [("--sid", f"{A},{B}"), ("--sid", str(A), "--sid", str(B))]
)
def test_two_sids_pass_with_one_replay_per_trace(
    tmp_path: Path, env: dict[str, str], skill: str, form: tuple[str, ...]
) -> None:
    out = lab(tmp_path, f"{A}=3 {B}=2", f"{A}=0 {B}=0") / "out"

    done = run(
        skill,
        tmp_path,
        env,
        *form,
        "--attack",
        str(out / "attack.pcap"),
        "--benign",
        str(out / "benign.pcap"),
    )

    assert done.returncode == 0, done.stdout + done.stderr
    assert (
        f"PASS rule      2 detection rules sid:{A},{B} + 1 {HELPER[skill]} helper(s)"
        in done.stdout
    )
    assert lines(done, "PASS attack") == [
        f"PASS attack    attack.pcap: 3 alert(s) for sid {A} (need >= 1)",
        f"PASS attack    attack.pcap: 2 alert(s) for sid {B} (need >= 1)",
    ]
    assert lines(done, "PASS benign") == [
        f"PASS benign    benign.pcap: 0 alerts for sid {A}",
        f"PASS benign    benign.pcap: 0 alerts for sid {B}",
    ]
    assert len(replays(env)) == 2  # the whole file, once per trace
    assert done.stdout.rstrip().endswith("RESULT PASS")


@pytest.mark.parametrize("skill", SNORT_SURICATA)
def test_a_sid_that_misses_fails_alone(
    tmp_path: Path, env: dict[str, str], skill: str
) -> None:
    out = lab(tmp_path, f"{A}=3 {B}=0", f"{A}=0 {B}=0") / "out"

    done = run(
        skill,
        tmp_path,
        env,
        "--sid",
        f"{A},{B}",
        "--attack",
        str(out / "attack.pcap"),
        "--benign",
        str(out / "benign.pcap"),
    )

    assert done.returncode == 2
    assert (
        f"PASS attack    attack.pcap: 3 alert(s) for sid {A} (need >= 1)" in done.stdout
    )
    assert (
        f"FAIL attack    attack.pcap: 0 alert(s) for sid {B} (need >= 1)" in done.stdout
    )
    assert f"alerts by gid:sid: 1:{A} 3" in done.stdout


@pytest.mark.parametrize("skill", SNORT_SURICATA)
def test_a_benign_alert_of_one_sid_fails_that_sid(
    tmp_path: Path, env: dict[str, str], skill: str
) -> None:
    out = lab(tmp_path, f"{A}=3 {B}=2", f"{A}=0 {B}=4") / "out"

    done = run(
        skill,
        tmp_path,
        env,
        "--sid",
        f"{A},{B}",
        "--attack",
        str(out / "attack.pcap"),
        "--benign",
        str(out / "benign.pcap"),
    )

    assert done.returncode == 2
    assert f"PASS benign    benign.pcap: 0 alerts for sid {A}" in done.stdout
    assert (
        f"FAIL benign    benign.pcap: 4 false-positive alert(s) for sid {B}"
        in done.stdout
    )


@pytest.mark.parametrize("skill", SNORT_SURICATA)
def test_a_scoped_attack_trace_gates_only_its_sids(
    tmp_path: Path, env: dict[str, str], skill: str
) -> None:
    one = lab(tmp_path, f"{A}=2 {B}=0", f"{A}=0 {B}=0", "lab1") / "out"
    two = lab(tmp_path, f"{A}=0 {B}=5", f"{A}=0 {B}=0", "lab2") / "out"

    done = run(
        skill,
        tmp_path,
        env,
        "--sid",
        f"{A},{B}",
        "--attack",
        f"{A}={one / 'attack.pcap'}",
        "--attack",
        f"{B}={two / 'attack.pcap'}",
        "--benign",
        str(one / "benign.pcap"),
    )

    assert done.returncode == 0, done.stdout + done.stderr
    assert (
        f"NOTE attack    attack.pcap: 0 alert(s) for sid {B} (not gated: this trace is scoped to sid {A})"
        in done.stdout
    )
    assert (
        f"NOTE attack    attack.pcap: 0 alert(s) for sid {A} (not gated: this trace is scoped to sid {B})"
        in done.stdout
    )
    assert not lines(done, "FAIL")


@pytest.mark.parametrize("skill", SNORT_SURICATA)
def test_every_sid_needs_a_trace_that_gates_it(
    tmp_path: Path, env: dict[str, str], skill: str
) -> None:
    out = lab(tmp_path, f"{A}=2", f"{A}=0") / "out"

    done = run(
        skill,
        tmp_path,
        env,
        "--sid",
        f"{A},{B}",
        "--attack",
        f"{A}={out / 'attack.pcap'}",
        "--benign",
        str(out / "benign.pcap"),
    )

    assert done.returncode == 1
    assert f"sid {B} has no --attack trace that gates it" in done.stderr


@pytest.mark.parametrize("skill", SNORT_SURICATA)
@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("--sid", f"{A},x"), "--sid must be the numeric sid"),
        (("--sid", f"{A},{A}"), "is listed twice"),
    ],
)
def test_a_bad_sid_list_is_a_usage_error(
    tmp_path: Path, env: dict[str, str], skill: str, args: tuple[str, ...], message: str
) -> None:
    out = lab(tmp_path, f"{A}=2", f"{A}=0") / "out"

    done = run(
        skill,
        tmp_path,
        env,
        *args,
        "--attack",
        str(out / "attack.pcap"),
        "--benign",
        str(out / "benign.pcap"),
    )

    assert done.returncode == 1 and message in done.stderr


@pytest.mark.parametrize("skill", SNORT_SURICATA)
def test_an_alerting_rule_left_out_of_the_list_fails_the_shape(
    tmp_path: Path, env: dict[str, str], skill: str
) -> None:
    out = lab(tmp_path, f"{A}=2 {B}=1", f"{A}=0") / "out"

    done = run(
        skill,
        tmp_path,
        env,
        "--sid",
        f"{A},{B}",
        "--attack",
        str(out / "attack.pcap"),
        "--benign",
        str(out / "benign.pcap"),
        rule=rules(tmp_path, skill, extra_alerting=True),
    )

    assert done.returncode == 2
    assert (
        "FAIL rule      1 other alerting rule(s)" in done.stdout
        and "or a sid given with --sid" in done.stdout
    )


@pytest.mark.parametrize("skill", SNORT_SURICATA)
def test_a_helper_given_as_a_sid_fails(
    tmp_path: Path, env: dict[str, str], skill: str
) -> None:
    out = lab(tmp_path, f"{A}=2", f"{A}=0") / "out"

    done = run(
        skill,
        tmp_path,
        env,
        "--sid",
        f"{A},{B},{H}",
        "--attack",
        str(out / "attack.pcap"),
        "--benign",
        str(out / "benign.pcap"),
    )

    assert done.returncode == 2
    assert (
        f"FAIL rule      the sid:{H} rule has {HELPER[skill]}, so it can never alert"
        in done.stdout
    )


@pytest.mark.parametrize("skill", SNORT_SURICATA)
def test_profiles_compare_the_verdict_of_every_sid(
    tmp_path: Path, env: dict[str, str], skill: str
) -> None:
    attack, benign = f"{A}=3 {B}=2", f"{A}=0 {B}=0"
    lab_dir = lab(tmp_path, attack, benign)
    all_profiles(
        lab_dir,
        {"checksum-bad": attack, "pcapng": attack},
        {"checksum-bad": benign, "pcapng": benign},
    )
    out = lab_dir / "out"

    done = run(
        skill,
        tmp_path,
        env,
        "--sid",
        f"{A},{B}",
        "--attack",
        str(out / "attack.pcap"),
        "--benign",
        str(out / "benign.pcap"),
        "--profiles",
        "rule-test",
    )

    assert done.returncode == 0, done.stdout + done.stderr
    prof = [l for l in lines(done, "PASS profile") if "alerts by sid" in l]
    assert any(f"alerts by sid {A}:3 {B}:2, same verdict" in l for l in prof)
    assert any(f"alerts by sid {A}:0 {B}:0, same verdict" in l for l in prof)
    assert not lines(done, "FAIL")


@pytest.mark.parametrize("skill", SNORT_SURICATA)
def test_profiles_flag_a_sid_that_changes_verdict(
    tmp_path: Path, env: dict[str, str], skill: str
) -> None:
    attack, benign = f"{A}=3 {B}=2", f"{A}=0 {B}=0"
    lab_dir = lab(tmp_path, attack, benign)
    all_profiles(
        lab_dir,
        {"checksum-bad": attack, "pcapng": f"{A}=3 {B}=0"},
        {"checksum-bad": benign, "pcapng": benign},
    )
    out = lab_dir / "out"

    done = run(
        skill,
        tmp_path,
        env,
        "--sid",
        f"{A},{B}",
        "--attack",
        str(out / "attack.pcap"),
        "--benign",
        str(out / "benign.pcap"),
        "--profiles",
        "rule-test",
    )

    assert done.returncode == 2
    fails = lines(done, "FAIL profile")
    assert fails and all(
        f"alerts by sid {A}:3 {B}:0 where the original gave >= 1 alert(s)" in l
        for l in fails
    )


# --------------------------------------------------------------------------- MMT: several property ids


def test_mmt_two_ids_compile_once_and_pass_per_id(
    tmp_path: Path, env: dict[str, str]
) -> None:
    out = lab(tmp_path, f"{IDA}=2 {IDB}=4", f"{IDA}=0 {IDB}=0") / "out"

    done = run(
        "mmt-rule-generator",
        tmp_path,
        env,
        "--id",
        f"{IDA},{IDB}",
        "--attack",
        str(out / "attack.pcap"),
        "--benign",
        str(out / "benign.pcap"),
    )

    assert done.returncode == 0, done.stdout + done.stderr
    assert len(lines(done, "PASS compile")) == 1
    assert [l.split(":")[0] for l in lines(done, "PASS info")] == [
        f"PASS info      id {IDA}",
        f"PASS info      id {IDB}",
    ]
    assert (
        f"PASS attack    attack.pcap: 2 alert(s) for rule {IDA} (need >= 1)"
        in done.stdout
    )
    assert (
        f"PASS attack    attack.pcap: 4 alert(s) for rule {IDB} (need >= 1)"
        in done.stdout
    )
    assert f"PASS benign    benign.pcap: 0 alerts for rule {IDB}" in done.stdout


def test_mmt_one_id_keeps_its_output(tmp_path: Path, env: dict[str, str]) -> None:
    out = lab(tmp_path, f"{IDA}=2 {IDB}=4", f"{IDA}=0 {IDB}=3") / "out"

    done = run(
        "mmt-rule-generator",
        tmp_path,
        env,
        "--id",
        str(IDA),
        "--attack",
        str(out / "attack.pcap"),
        "--benign",
        str(out / "benign.pcap"),
    )

    assert done.returncode == 0, done.stdout + done.stderr
    (info,) = lines(done, "PASS info")
    assert "variables  1 (ip.src)" in info and f"id {IDA}:" not in info
    assert (
        f"PASS attack    attack.pcap: 2 alert(s) for rule {IDA} (need >= 1)"
        in done.stdout
    )
    assert "PASS benign    benign.pcap: 0 alerts" in lines(done, "PASS benign")


def test_mmt_scoped_attack_and_a_missing_id(
    tmp_path: Path, env: dict[str, str]
) -> None:
    one = lab(tmp_path, f"{IDA}=2", f"{IDA}=0", "lab1") / "out"
    two = lab(tmp_path, f"{IDB}=1", f"{IDB}=0", "lab2") / "out"

    scoped = run(
        "mmt-rule-generator",
        tmp_path,
        env,
        "--id",
        f"{IDA},{IDB}",
        "--attack",
        f"{IDA}={one / 'attack.pcap'}",
        "--attack",
        f"{IDB}={two / 'attack.pcap'}",
        "--benign",
        str(one / "benign.pcap"),
    )
    unknown = run(
        "mmt-rule-generator",
        tmp_path,
        env,
        "--id",
        f"{IDA},999",
        "--attack",
        str(one / "attack.pcap"),
    )
    ungated = run(
        "mmt-rule-generator",
        tmp_path,
        env,
        "--id",
        f"{IDA},{IDB}",
        "--attack",
        f"{IDA}={one / 'attack.pcap'}",
    )

    assert scoped.returncode == 0, scoped.stdout + scoped.stderr
    assert (
        f"NOTE attack    attack.pcap: 0 alert(s) for rule {IDB} (not gated: this pcap is scoped to id {IDA})"
        in scoped.stdout
    )
    assert unknown.returncode == 1 and 'property_id="999" not found' in unknown.stderr
    assert (
        ungated.returncode == 1
        and f"id {IDB} has no --attack pcap that gates it" in ungated.stderr
    )


def test_mmt_id_given_last_without_a_value_is_a_usage_error(
    tmp_path: Path, env: dict[str, str]
) -> None:
    done = subprocess.run(
        [
            script("mmt-rule-generator", "test_rule.sh"),
            "--rule",
            str(xml(tmp_path)),
            "--id",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )

    assert done.returncode == 1 and "--id needs a value" in done.stderr


def test_mmt_a_benign_alert_names_its_id(tmp_path: Path, env: dict[str, str]) -> None:
    out = lab(tmp_path, f"{IDA}=2 {IDB}=4", f"{IDA}=0 {IDB}=1") / "out"

    done = run(
        "mmt-rule-generator",
        tmp_path,
        env,
        "--id",
        f"{IDA},{IDB}",
        "--attack",
        str(out / "attack.pcap"),
        "--benign",
        str(out / "benign.pcap"),
    )

    assert done.returncode == 2
    assert (
        f"FAIL benign    benign.pcap: 1 false-positive alert(s) for rule {IDB}"
        in done.stdout
    )


@pytest.mark.parametrize(
    "skill", ["snort-rule-generator", "suricata-rule-generator", "mmt-rule-generator"]
)
def test_step_6_documents_several_rules_per_file(skill: str) -> None:
    text = (REAL_SKILLS / skill / "SKILL.md").read_text(encoding="utf-8")
    step6 = text.split("## Step 6", 1)[1].split("## Step 7", 1)[0]
    flag = "--id" if skill == "mmt-rule-generator" else "--sid"

    assert f"{flag} <a>,<b>" in step6 and "=<pcap>" in step6 and "one replay" in step6
