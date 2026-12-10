"""#135: shared-host hygiene. Container labels and a container cap for snort.sh, suricata.sh and the MMT shim.

Docker never runs here: a fake docker on PATH records its arguments (tests/test_rule_profiles.py).
"""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

import pytest
from helpers import REAL_SKILLS
from test_rule_profiles import (
    FAKE_DOCKER,
    GENERATORS,
    executable,
    make_lab,
    rule_file,
    run_test_rule,
    script,
)

ENGINES = {"snort-rule-generator": "snort.sh", "suricata-rule-generator": "suricata.sh"}

# A fake docker whose "run" sleeps and logs its start and end, to see how many containers overlap.
SLOW_DOCKER = r"""#!/usr/bin/env python3
import os, sys, time
args = sys.argv[1:]
if args and args[0] == "run":
    with open(os.environ["FAKE_DOCKER_TIMES"], "a") as f:
        f.write(f"start {time.time()}\n")
    time.sleep(float(os.environ.get("FAKE_DOCKER_SLEEP", "0.6")))
    with open(os.environ["FAKE_DOCKER_TIMES"], "a") as f:
        f.write(f"end {time.time()}\n")
os.execv(os.environ["FAKE_DOCKER_REAL"], [os.environ["FAKE_DOCKER_REAL"], *args])
"""

# A fake docker for the shim: create / cp / rm for install, and "run" logged.
SHIM_DOCKER = r"""#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_DOCKER_LOG"], "a") as f:
    f.write(" ".join(args) + "\n")
if args[:1] == ["create"]:
    print("c0ffee")
elif args[:1] == ["cp"]:
    src, dst = args[1], args[2]
    if src.endswith("/check/pcap/."):
        open(os.path.join(dst, "sanity.pcap"), "w").close()
    else:
        open(dst, "w").write("/* header */\n")
elif args[:1] == ["run"]:
    print("tool ran")
"""


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    bindir = tmp_path / "bin"
    executable(bindir / "docker", FAKE_DOCKER)
    for d in ("cache", "tmp", "slots"):
        (tmp_path / d).mkdir()
    base = {k: v for k, v in os.environ.items() if not k.startswith("SRG_")}
    return {
        **base,
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "FAKE_DOCKER_LOG": str(tmp_path / "docker.log"),
        "SNORT_IMAGE": "fake/snort",
        "SURICATA_IMAGE": "fake/suricata",
        "SNORT_RULE_GEN_CACHE": str(tmp_path / "cache"),
        "SRG_SLOT_DIR": str(tmp_path / "slots"),
        "TMPDIR": str(tmp_path / "tmp"),
    }


def docker_runs(env: dict[str, str]) -> list[str]:
    log = Path(env["FAKE_DOCKER_LOG"])
    return (
        [line for line in log.read_text().splitlines() if line.startswith("run ")]
        if log.exists()
        else []
    )


def replay(
    skill: str, tmp_path: Path, env: dict[str, str], *extra: str, out: str = "o"
) -> subprocess.Popen[str]:
    pcap = tmp_path / "t.pcap"
    pcap.write_text("default=1\n")
    cmd = [
        script(skill, ENGINES[skill]),
        "replay",
        "--rules",
        str(rule_file(tmp_path)),
        "--pcap",
        str(pcap),
        "--out",
        str(tmp_path / out),
        *extra,
    ]
    return subprocess.Popen(
        cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )


def test_the_docker_helper_is_identical_in_the_three_generators() -> None:
    copies = {
        skill: (REAL_SKILLS / skill / "scripts" / "srg_docker.sh").read_bytes()
        for skill in GENERATORS
    }
    assert len(set(copies.values())) == 1


@pytest.mark.parametrize("skill", list(ENGINES))
def test_every_container_carries_the_skill_label_the_env_labels_and_the_option_labels(
    tmp_path: Path, env: dict[str, str], skill: str
) -> None:
    env = {**env, "SRG_DOCKER_LABEL": "team=g1, batch=us26"}

    proc = replay(skill, tmp_path, env, "--label", "us26-improve=skills")
    out, err = proc.communicate(timeout=60)

    assert proc.returncode == 0, out + err
    runs = docker_runs(env)
    assert runs
    for run in runs:
        for label in (
            f"security-rule-generator.skill={skill}",
            "team=g1",
            "batch=us26",
            "us26-improve=skills",
        ):
            assert f" --label={label} " in f" {run} ", run


@pytest.mark.parametrize("skill", list(ENGINES))
def test_without_labels_only_the_skill_label_is_added(
    tmp_path: Path, env: dict[str, str], skill: str
) -> None:
    proc = replay(skill, tmp_path, env)
    proc.communicate(timeout=60)

    for run in docker_runs(env):
        assert (
            run.count("--label=") == 1
            and f"--label=security-rule-generator.skill={skill}" in run
        )


@pytest.mark.parametrize("skill", list(ENGINES))
@pytest.mark.parametrize(
    ("label", "message"),
    [
        ("nokey", "takes key=value"),
        ("k=a,b", "holds a comma"),
        ("-k=v", "is not [A-Za-z0-9]"),
        ("k=a b", "holds a comma, space"),
    ],
)
def test_a_malformed_label_stops_before_any_container(
    tmp_path: Path, env: dict[str, str], skill: str, label: str, message: str
) -> None:
    proc = replay(skill, tmp_path, env, "--label", label)
    _, err = proc.communicate(timeout=60)

    assert proc.returncode == 1
    assert message in err
    assert docker_runs(env) == []


@pytest.mark.parametrize("skill", GENERATORS)
def test_test_rule_passes_its_labels_to_every_container(
    tmp_path: Path, env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab")

    done = run_test_rule(
        skill,
        tmp_path,
        env,
        lab,
        "--label",
        "us26-improve=skills",
        "--max-parallel",
        "3",
    )

    assert done.returncode == 0, done.stdout + done.stderr
    if (
        skill != "mmt-rule-generator"
    ):  # MMT's test_rule.sh runs no container itself: the shim reads the env
        runs = docker_runs(env)
        assert runs and all("--label=us26-improve=skills" in run for run in runs)


@pytest.mark.parametrize("skill", GENERATORS)
def test_test_rule_rejects_a_bad_label_or_cap(
    tmp_path: Path, env: dict[str, str], skill: str
) -> None:
    lab = make_lab(tmp_path / "lab")

    bad_label = run_test_rule(skill, tmp_path, env, lab, "--label", "oops")
    bad_cap = run_test_rule(skill, tmp_path, env, lab, "--max-parallel", "many")

    assert bad_label.returncode == 1 and "takes key=value" in bad_label.stderr
    assert bad_cap.returncode == 1 and "takes a number of containers" in bad_cap.stderr


def overlap(times: Path) -> int:
    """The largest number of fake containers running at the same time."""
    events = sorted(
        (float(t), 1 if kind == "start" else -1)
        for kind, t in (line.split() for line in times.read_text().splitlines())
    )
    now = peak = 0
    for _, step in events:
        now += step
        peak = max(peak, now)
    return peak


@pytest.mark.parametrize("skill", list(ENGINES))
@pytest.mark.parametrize(
    ("cap", "how", "most"),
    [(None, None, 3), ("1", "env", 1), ("1", "option", 1), ("2", "env", 2)],
)
def test_the_cap_bounds_the_containers_running_at_once(
    tmp_path: Path,
    env: dict[str, str],
    skill: str,
    cap: str | None,
    how: str | None,
    most: int,
) -> None:
    bindir = tmp_path / "bin"
    real = bindir / "docker-real"
    (bindir / "docker").rename(real)
    executable(bindir / "docker", SLOW_DOCKER)
    env = {
        **env,
        "FAKE_DOCKER_REAL": str(real),
        "FAKE_DOCKER_TIMES": str(tmp_path / "times"),
    }
    extra: tuple[str, ...] = ()
    if how == "env":
        env["SRG_MAX_CONTAINERS"] = str(cap)
    elif how == "option":
        extra = ("--max-parallel", str(cap))
    if (
        skill == "suricata-rule-generator"
    ):  # its uid lookups start containers too: keep them out of the timing
        env["FAKE_DOCKER_SLEEP"] = "0.6"

    procs = [replay(skill, tmp_path, env, *extra, out=f"o{i}") for i in range(3)]
    for proc in procs:
        out, err = proc.communicate(timeout=120)
        assert proc.returncode == 0, out + err

    peak = overlap(tmp_path / "times")
    assert peak <= most
    if cap is None:
        assert peak >= 2  # without a cap the three replays do overlap
    assert list((tmp_path / "slots").iterdir()) == []  # every slot released


def test_a_slot_left_by_a_dead_process_is_taken_over(
    tmp_path: Path, env: dict[str, str]
) -> None:
    stale = tmp_path / "slots" / "1"
    stale.mkdir()
    (stale / "pid").write_text("999999\n")
    env = {**env, "SRG_MAX_CONTAINERS": "1", "SRG_SLOT_WAIT": "3"}

    proc = replay("snort-rule-generator", tmp_path, env)
    out, err = proc.communicate(timeout=60)

    assert proc.returncode == 0, out + err


def test_a_held_slot_times_out_with_a_clear_error(
    tmp_path: Path, env: dict[str, str]
) -> None:
    held = tmp_path / "slots" / "1"
    held.mkdir()
    (held / "pid").write_text(f"{os.getpid()}\n")  # this test process: alive
    env = {**env, "SRG_MAX_CONTAINERS": "1", "SRG_SLOT_WAIT": "1"}

    start = time.time()
    proc = replay("snort-rule-generator", tmp_path, env)
    _, err = proc.communicate(timeout=60)

    assert proc.returncode == 1
    assert "no free container slot" in err
    assert time.time() - start < 30


# --------------------------------------------------------------------------- the MMT shim


@pytest.fixture
def shim_env(tmp_path: Path, env: dict[str, str]) -> dict[str, str]:
    executable(tmp_path / "bin" / "docker", SHIM_DOCKER)
    return {**env, "MMT_IMAGE": "fake/mmt"}


def test_shim_install_links_the_tools_and_copies_the_sanity_pcaps(
    tmp_path: Path, shim_env: dict[str, str]
) -> None:
    shim = tmp_path / "shim"

    done = subprocess.run(
        [script("mmt-rule-generator", "mmt_shim.sh"), "install", str(shim)],
        env=shim_env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert done.returncode == 0, done.stdout + done.stderr
    for tool in ("compile_rule", "mmt_sec_standalone", "rule_info", "gen_dpi_header"):
        assert (shim / tool).is_symlink() and os.access(shim / tool, os.X_OK), tool
    assert (shim / "check" / "pcap" / "sanity.pcap").is_file()
    assert (shim / "src" / "dpi" / "mmt_dpi.h").is_file()
    log = Path(shim_env["FAKE_DOCKER_LOG"]).read_text()
    assert (
        "create --label=security-rule-generator.skill=mmt-rule-generator fake/mmt true"
        in log
    )
    assert "rm c0ffee" in log


def test_shim_runs_the_tool_in_the_image_with_labels_and_same_path_mounts(
    tmp_path: Path, shim_env: dict[str, str]
) -> None:
    shim = tmp_path / "shim"
    subprocess.run(
        [script("mmt-rule-generator", "mmt_shim.sh"), "install", str(shim)],
        env=shim_env,
        check=True,
        capture_output=True,
    )
    work = tmp_path / "work"
    (work / "rules").mkdir(parents=True)
    rule = tmp_path / "in" / "230.demo.xml"
    rule.parent.mkdir()
    rule.write_text("<beginning/>\n")
    env = {
        **shim_env,
        "SRG_DOCKER_LABEL": "us26-improve=skills",
        "SRG_MAX_CONTAINERS": "2",
    }

    done = subprocess.run(
        [
            str(shim / "compile_rule"),
            str(work / "rules" / "230.so"),
            str(rule),
            "-Werror",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        cwd=work,
    )

    assert done.returncode == 0, done.stderr
    assert done.stdout == "tool ran\n"
    (run,) = docker_runs(env)
    real = lambda p: str(p.resolve())
    assert (
        "--label=security-rule-generator.skill=mmt-rule-generator --label=us26-improve=skills"
        in run
    )
    assert "--rm --init --network none" in run and "-e HOME=/tmp" in run
    for d in (work, work / "rules", rule.parent):
        assert f"-v {real(d)}:{real(d)}" in run
    assert run.endswith(
        f"-w {real(work)} fake/mmt /opt/mmt-security/compile_rule {work / 'rules' / '230.so'} {rule} -Werror"
    )
    assert " -t " not in f" {run} " and " -i " not in f" {run} "
    assert list((tmp_path / "slots").iterdir()) == []


def mounts_of(run: str) -> list[tuple[str, str]]:
    words = run.split()
    return [tuple(words[i + 1].split(":", 1)) for i, w in enumerate(words) if w == "-v"]  # type: ignore[misc]


@pytest.mark.parametrize("relative", [False, True])
def test_shim_mounts_every_argument_dir_at_the_path_the_tool_receives_through_a_symlink(
    tmp_path: Path, shim_env: dict[str, str], relative: bool
) -> None:
    # macOS /tmp -> /private/tmp (test_rule.sh's mktemp -d /tmp/...), or a symlinked checkout on Linux
    shim = tmp_path / "shim"
    subprocess.run(
        [script("mmt-rule-generator", "mmt_shim.sh"), "install", str(shim)],
        env=shim_env,
        check=True,
        capture_output=True,
    )
    real = tmp_path / "real"
    (real / "rules").mkdir(parents=True)
    (real / "in").mkdir()
    (real / "in" / "230.demo.xml").write_text("<beginning/>\n")
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    if relative:
        args = ["rules/230.so", "in/230.demo.xml"]
    else:
        args = [str(link / "rules" / "230.so"), str(link / "in" / "230.demo.xml")]
    env = {**shim_env, "PWD": str(link)}

    done = subprocess.run(
        [str(shim / "compile_rule"), *args, "-Werror"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        cwd=link,
    )

    assert done.returncode == 0, done.stderr
    (run,) = docker_runs(env)
    mounts = mounts_of(run)
    targets = [dst for _, dst in mounts]
    assert len(targets) == len(set(targets)), run
    workdir = run.split(" -w ", 1)[1].split()[0]
    assert workdir in targets
    for arg in run.split("/opt/mmt-security/compile_rule ", 1)[1].split():
        if arg.startswith("-"):
            continue
        inside = os.path.dirname(
            arg if os.path.isabs(arg) else os.path.join(workdir, arg)
        )
        assert inside in targets, f"{arg}: {inside} is not mounted in {run}"
        src = {dst: s for s, dst in mounts}[inside]
        assert (
            Path(src).resolve()
            == Path(
                inside
                if os.path.isabs(arg)
                else os.path.join(link, os.path.dirname(arg))
            ).resolve()
        )


def test_shim_without_an_image_is_an_environment_error(
    tmp_path: Path, shim_env: dict[str, str]
) -> None:
    env = {k: v for k, v in shim_env.items() if k != "MMT_IMAGE"}

    done = subprocess.run(
        [
            script("mmt-rule-generator", "mmt_shim.sh"),
            "install",
            str(tmp_path / "shim"),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert done.returncode == 1
    assert "set MMT_IMAGE" in done.stderr


@pytest.mark.parametrize("skill", GENERATORS)
def test_skill_text_documents_labels_the_cap_and_exact_name_copies(skill: str) -> None:
    text = (REAL_SKILLS / skill / "SKILL.md").read_text(encoding="utf-8")
    shared = (
        text.split("### Shared host", 1)[1].split("\n## ", 1)[0]
        if "### Shared host" in text
        else ""
    )

    assert "--label" in shared and "SRG_DOCKER_LABEL" in shared
    assert "--max-parallel" in shared and "SRG_MAX_CONTAINERS" in shared
    assert "exact name" in shared and "#110" in shared
    if skill == "mmt-rule-generator":
        assert "mmt_shim.sh install" in shared
