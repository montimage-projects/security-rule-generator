#!/usr/bin/env bash
# Run the mmt-security tools in a Docker image, for a host where MMT does not build or must not run
# (macOS, a shared host). test_rule.sh, probe_attrs.sh and regression.sh call the tools of MMT_SEC_REPO;
# point MMT_SEC_REPO at a shim dir and each tool runs in a container instead.
#
# Usage:
#   mmt_shim.sh install DIR    make DIR a shim dir: compile_rule, mmt_sec_standalone, rule_info and
#                              gen_dpi_header link to this script; check/pcap/*.pcap and src/dpi/mmt_dpi.h are
#                              copied from the image (MMT_SHIM_SRC, default /opt/mmt-security) when it has them
#   DIR/<tool> ARGS...         run that tool in MMT_IMAGE with ARGS (what test_rule.sh does)
#   mmt_shim.sh --help         print this usage
#
# Each run: docker run --rm --init --network none --user <uid>:<gid> -e HOME=/tmp, the current dir and the
# directory of every path argument bind-mounted at the same path (absolute and relative paths work
# unchanged; a dir reached through a symlink, like macOS /tmp, is also mounted at the path the tool gets),
# plus MMT_EXTRA_MOUNTS (colon-separated dirs); never -t or -i (a tty adds \r to what
# test_rule.sh greps). Labels and the container cap come from srg_docker.sh: --label=security-rule-
# generator.skill=mmt-rule-generator plus SRG_DOCKER_LABEL (k=v, comma-separated), and at most
# SRG_MAX_CONTAINERS containers at once. A tool has no --label option of its own: test_rule.sh --label K=V
# and --max-parallel N export these two variables.
# Env: MMT_IMAGE (required: an image holding the built tools in MMT_SHIM_SRC, e.g. one built FROM
#      mmt/mmt-security), MMT_SHIM_SRC (default /opt/mmt-security), MMT_EXTRA_MOUNTS.
# --valgrind is not supported through the shim (valgrind would wrap the docker client).
# Exit: the tool's exit code; 1 on a usage or environment error.
set -u

die() { echo "mmt shim: $*" >&2; exit 1; }
# the real file behind a symlink chain (no readlink -f on older macOS)
self="$0"
while [ -L "$self" ]; do
  l="$(readlink "$self")"
  case "$l" in /*) self="$l";; *) self="$(dirname "$self")/$l";; esac
done
HERE="$(cd "$(dirname "$self")" && pwd)"
[ -f "$HERE/srg_docker.sh" ] || die "missing $HERE/srg_docker.sh; reinstall the skill."
. "$HERE/srg_docker.sh"
srg_labels_init mmt-rule-generator
[ -z "${SRG_MAX_CONTAINERS:-}" ] || srg_max_set "$SRG_MAX_CONTAINERS"
trap 'srg_slot_release' EXIT
trap 'exit 130' INT TERM
SRC="${MMT_SHIM_SRC:-/opt/mmt-security}"
TOOLS="compile_rule mmt_sec_standalone rule_info gen_dpi_header"

need_image() {
  [ -n "${MMT_IMAGE:-}" ] || die "set MMT_IMAGE to a local image that holds the built mmt-security tools in $SRC"
  command -v docker >/dev/null 2>&1 || die "docker not found on PATH"
}

install() {
  local dir="${1:-}" t c
  [ -n "$dir" ] || die "install needs a DIR. Example: $0 install \"$HOME/.cache/mmt-shim\""
  need_image
  mkdir -p "$dir/check/pcap" "$dir/src/dpi" || die "cannot create $dir"
  for t in $TOOLS; do ln -sf "$HERE/mmt_shim.sh" "$dir/$t" || die "cannot link $dir/$t"; done
  c="$(docker create ${SRG_LABEL_ARGS[@]+"${SRG_LABEL_ARGS[@]}"} "$MMT_IMAGE" true)" || die "docker create $MMT_IMAGE failed"
  if docker cp "$c:$SRC/check/pcap/." "$dir/check/pcap/" >/dev/null 2>&1; then echo "OK check/pcap copied from $MMT_IMAGE:$SRC"
  else echo "NOTE no $SRC/check/pcap in $MMT_IMAGE: test_rule.sh's sanity run falls back to -l"; fi
  if docker cp "$c:$SRC/src/dpi/mmt_dpi.h" "$dir/src/dpi/mmt_dpi.h" >/dev/null 2>&1; then echo "OK src/dpi/mmt_dpi.h copied"
  else echo "NOTE no $SRC/src/dpi/mmt_dpi.h in $MMT_IMAGE: pass dpi_lookup.py --header another copy"; fi
  docker rm "$c" >/dev/null 2>&1
  echo "OK shim dir $dir: export MMT_SEC_REPO=$dir MMT_IMAGE=$MMT_IMAGE"
}

MOUNTS=(); SEEN=" "
# addm DIR: mount an existing dir at its physical path and, when DIR goes through a symlink, also at its
# logical path (the one the tool receives in its arguments); each container path once
addm() {
  local d l t
  [ -d "$1" ] || return 0
  d="$(CDPATH='' cd -P -- "$1" && pwd -P)" || return 0
  case "$d" in /|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*) return 0;; esac
  l="$(CDPATH='' cd -- "$1" && pwd)" || l="$d"
  for t in "$d" "$l"; do
    case "$t" in /|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*) continue;; esac
    case "$SEEN" in *" $t "*) continue;; esac
    SEEN="$SEEN$t "; MOUNTS+=(-v "$d:$t")
  done
}

run_tool() {
  local tool="$1" a e; shift
  need_image
  addm "$PWD"
  for a in "$@"; do
    case "$a" in -*) continue;; esac
    if [ -d "$a" ]; then addm "$a"; elif [ -e "$a" ] || [ -d "$(dirname -- "$a")" ]; then addm "$(dirname -- "$a")"; fi
  done
  local IFS=:
  for e in ${MMT_EXTRA_MOUNTS:-}; do [ -n "$e" ] && addm "$e"; done
  unset IFS
  srg_docker_run --rm --init --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
    ${MOUNTS[@]+"${MOUNTS[@]}"} -w "$(pwd -P)" "$MMT_IMAGE" "$SRC/$tool" "$@"
}

name="$(basename "$0")"
case "$name" in
  compile_rule|mmt_sec_standalone|rule_info|gen_dpi_header) run_tool "$name" "$@"; exit $?;;
esac
case "${1:-}" in
  install) shift; install "$@";;
  -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$self";;
  "") die "missing subcommand. Run '$0 --help' for usage.";;
  *) die "unknown subcommand '$1'; call the tools through a dir made by '$0 install DIR'";;
esac
