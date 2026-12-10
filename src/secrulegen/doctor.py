"""Environment checks: what the skills' Step 0 preflight needs."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from .errors import UsageError
from .skills import discover_skills, resolve_skills_dir

Level = Literal["required", "degraded", "optional"]

DEFAULT_MMT_DPI_DIR = "/opt/mmt/dpi"
DEFAULT_DOCKER_SOCKET = "/var/run/docker.sock"
_ENGINE_BINARIES = ("compile_rule", "mmt_sec_standalone", "rule_info")
_CYBERLAB_ENTRY_DIRS = (
    "skills/cyberlab/scripts",
    ".agents/skills/cyberlab/scripts",
    "scripts",
    "",
)
_COMMAND_TIMEOUT = 20
_DOCKERENV = Path("/.dockerenv")

Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess[str]"]


@dataclass(frozen=True)
class DoctorCheck:
    """One check. `level` says what a failure costs: `required` (runs cannot work),
    `degraded` (runs work but end at most PARTIAL) or `optional`."""

    name: str
    ok: bool
    level: Level
    detail: str
    hint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def doctor_exit_code(checks: Sequence[DoctorCheck]) -> int:
    """0 when nothing required or degrading is missing, 1 for a required failure, 2 for a degraded one."""
    failed = {check.level for check in checks if not check.ok}
    if "required" in failed:
        return 1
    return 2 if "degraded" in failed else 0


def _run(command: Sequence[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=_COMMAND_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(command, 127, "", str(exc))


def _tool(
    name: str, level: Level, hint: str, which: Callable[[str], str | None]
) -> DoctorCheck:
    path = which(name)
    return DoctorCheck(
        name, path is not None, level, path or "not on PATH", "" if path else hint
    )


def _skills(skills_dir: str | os.PathLike[str] | None) -> DoctorCheck:
    try:
        found = resolve_skills_dir(skills_dir)
        count = len(discover_skills([found]))
    except UsageError as exc:
        return DoctorCheck("skills", False, "required", str(exc), exc.hint or "")
    return DoctorCheck("skills", True, "required", f"{count} skills in {found}")


def _checkout(checkout: Path) -> list[DoctorCheck]:
    if not (checkout / "src" / "main_gen_plugin.c").is_file():
        return [
            DoctorCheck(
                "mmt-security checkout",
                False,
                "required",
                f"{checkout} is not an mmt-security checkout (no src/main_gen_plugin.c)",
                "clone https://github.com/Montimage/mmt-security and pass it with --checkout",
            )
        ]
    missing = [
        name for name in _ENGINE_BINARIES if not os.access(checkout / name, os.X_OK)
    ]
    return [
        DoctorCheck("mmt-security checkout", True, "required", str(checkout)),
        DoctorCheck(
            "engine binaries",
            not missing,
            "required",
            f"missing in {checkout}: {', '.join(missing)}"
            if missing
            else ", ".join(_ENGINE_BINARIES),
            ""
            if not missing
            else f"run 'make compile_rule standalone rule_info' in {checkout} (Linux, with MMT-DPI installed)",
        ),
    ]


def _mmt_dpi(env: Mapping[str, str]) -> DoctorCheck:
    root = Path(env.get("MMT_DPI_DIR") or DEFAULT_MMT_DPI_DIR)
    present = (root / "lib" / "libmmt_core.so").exists() or (
        root / "include" / "mmt_core.h"
    ).is_file()
    return DoctorCheck(
        "MMT-DPI",
        present,
        "required",
        str(root) if present else f"no libmmt_core.so or mmt_core.h under {root}",
        ""
        if present
        else "install MMT-DPI (https://github.com/Montimage/mmt-dpi) or set MMT_DPI_DIR; on macOS use the container image",
    )


def _docker(
    env: Mapping[str, str], which: Callable[[str], str | None], run: Runner
) -> tuple[DoctorCheck, bool]:
    degraded = "labs are skipped and a run ends at most PARTIAL"
    if which("docker") is None:
        return DoctorCheck(
            "docker",
            False,
            "degraded",
            f"docker CLI not on PATH; {degraded}",
            "install the Docker CLI",
        ), False
    host = env.get("DOCKER_HOST", "")
    socket = (
        host.removeprefix("unix://")
        if host.startswith("unix://")
        else DEFAULT_DOCKER_SOCKET
    )
    info = run(["docker", "info", "--format", "{{.ServerVersion}}"])
    if info.returncode == 0:
        return DoctorCheck(
            "docker", True, "degraded", f"server {info.stdout.strip()}"
        ), True
    if "permission denied" in info.stderr.lower():
        return (
            DoctorCheck(
                "docker",
                False,
                "required",
                f"permission denied on the Docker socket {socket}",
                f"start the container with --group-add $(stat -c %g {socket}), or do not mount the socket",
            ),
            False,
        )
    if not host and not Path(socket).exists():
        detail = f"no Docker socket at {socket}; {degraded}"
        hint = f"mount the host socket (-v {socket}:{socket}) to run labs; this gives the container root on the host"
    else:
        detail = f"docker daemon not reachable; {degraded}"
        hint = "start Docker, or check DOCKER_HOST"
    return DoctorCheck("docker", False, "degraded", detail, hint), False


def _mount_paths(
    paths: Sequence[Path], env: Mapping[str, str], run: Runner
) -> DoctorCheck | None:
    """Inside a container with the socket mounted, lab containers resolve bind mounts on the host,
    so the checkout, work dir and cyberlab must sit at the same absolute path on both sides."""
    if not _DOCKERENV.exists():
        return None
    inspect = run(
        ["docker", "inspect", "--format", "{{json .Mounts}}", env.get("HOSTNAME", "")]
    )
    if inspect.returncode != 0:
        return DoctorCheck(
            "docker mount paths",
            False,
            "degraded",
            "cannot inspect this container's mounts",
            "run the container with its default hostname so 'docker inspect $HOSTNAME' works",
        )
    mounts = {
        m["Destination"]: m["Source"]
        for m in json.loads(inspect.stdout)
        if m.get("Type") == "bind"
    }
    differing = []
    for path in paths:
        mount = next(
            (
                d
                for d in sorted(mounts, key=len, reverse=True)
                if str(path) == d or str(path).startswith(d.rstrip("/") + "/")
            ),
            None,
        )
        if mount is None:
            differing.append(f"{path} is not a bind mount")
        elif mounts[mount] != mount:
            differing.append(f"{mounts[mount]} is mounted at {mount}")
    return DoctorCheck(
        "docker mount paths",
        not differing,
        "degraded",
        "; ".join(differing) if differing else "host and container paths are identical",
        ""
        if not differing
        else "mount each directory at its host path (-v /abs/dir:/abs/dir) so lab containers see the same files",
    )


def find_cyberlab(checkout: Path, env: Mapping[str, str]) -> Path | None:
    """Locate a cyberlab checkout the way the skills' cyberlab_deps.sh does: `$CYBERLAB_DIR`, then `<checkout>/../cyberlab`."""
    roots = [Path(env["CYBERLAB_DIR"])] if env.get("CYBERLAB_DIR") else []
    roots.append(checkout.parent / "cyberlab")
    for root in roots:
        for sub in _CYBERLAB_ENTRY_DIRS:
            entry = root / sub / "cyberlab"
            if entry.is_file() and os.access(entry, os.X_OK):
                return entry.parent
    return None


def _cyberlab(
    checkout: Path,
    env: Mapping[str, str],
    which: Callable[[str], str | None],
    run: Runner,
) -> DoctorCheck:
    if which("asm") is not None and run(["asm", "deps", "--help"]).returncode == 0:
        return DoctorCheck("cyberlab", True, "degraded", "asm deps")
    local = find_cyberlab(checkout, env)
    if local is not None:
        return DoctorCheck("cyberlab", True, "degraded", f"local checkout: {local}")
    return DoctorCheck(
        "cyberlab",
        False,
        "degraded",
        f"no 'asm deps' and no checkout in CYBERLAB_DIR or {checkout.parent / 'cyberlab'}; labs are skipped and a run ends at most PARTIAL",
        "clone https://github.com/montimage-projects/cyberlab and set CYBERLAB_DIR to it",
    )


def run_doctor(
    *,
    checkout: str | os.PathLike[str],
    work_dir: str | os.PathLike[str] | None = None,
    skills_dir: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    which: Callable[[str], str | None] = shutil.which,
    run: Runner = _run,
) -> list[DoctorCheck]:
    """Check the environment and return one `DoctorCheck` per dependency."""
    environ = os.environ if env is None else env
    repo = Path(os.path.realpath(Path(checkout).expanduser()))
    checks = [_skills(skills_dir), *_checkout(repo), _mmt_dpi(environ)]
    checks.append(_tool("python3", "required", "install Python 3", which))
    checks.append(
        _tool(
            "xmllint",
            "required",
            "install libxml2-utils (Debian/Ubuntu) or libxml2",
            which,
        )
    )
    docker, docker_ok = _docker(environ, which, run)
    checks.append(docker)
    cyberlab = _cyberlab(repo, environ, which, run)
    checks.append(cyberlab)
    if docker_ok:
        paths = [repo]
        if work_dir is not None:
            paths.append(Path(os.path.realpath(Path(work_dir).expanduser())))
        local_cyberlab = find_cyberlab(repo, environ)
        if local_cyberlab is not None:
            paths.append(local_cyberlab)
        mounts = _mount_paths(paths, environ, run)
        if mounts is not None:
            checks.append(mounts)
    checks.append(
        _tool(
            "gh",
            "optional",
            "install the GitHub CLI to open pull requests in interactive runs",
            which,
        )
    )
    checks.append(
        _tool("tshark", "optional", "install tshark to inspect traces", which)
    )
    checks.append(
        _tool(
            "valgrind",
            "optional",
            "install valgrind for the memory check of the last test iteration",
            which,
        )
    )
    return checks
