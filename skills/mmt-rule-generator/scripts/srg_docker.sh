# shellcheck shell=bash
# srg_docker.sh: container labels and a container cap for the wrappers that start Docker containers
# (snort.sh, suricata.sh, mmt_shim.sh). Sourced, never run. One byte-identical copy in each generator skill.
#
# Labels: every container gets --label=security-rule-generator.skill=<skill>, plus each k=v from
#   SRG_DOCKER_LABEL (comma- or space-separated, e.g. SRG_DOCKER_LABEL=us26-improve=skills) and from the
#   wrapper's --label k=v options. A key is [A-Za-z0-9][A-Za-z0-9._/-]*; a value has no comma, space or quote.
# Cap: SRG_MAX_CONTAINERS=N (or the wrapper's --max-parallel N) lets at most N containers started through
#   these wrappers run at once for this user: each container holds a slot dir N..1 under SRG_SLOT_DIR
#   (default ${XDG_CACHE_HOME:-$HOME/.cache}/security-rule-generator/slots) while it runs. A wrapper waits
#   for a free slot (polling every second) up to SRG_SLOT_WAIT seconds (default 1800), then stops with an
#   error. A slot whose owner pid is gone is taken over. Unset or 0: no cap.
# Bash 3.2 compatible (macOS), no flock: mkdir is the atomic step.

SRG_LABEL_ARGS=()
SRG_SLOT_HELD=""
# fd 8 keeps the caller's stderr: a slot error must reach it even when the container's output is redirected
exec 8>&2
srg_die() { echo "Error: $*" >&8; exit 1; }

# srg_label_add K=V: validate one label and append it as a single --label=K=V word
srg_label_add() {
  case "$1" in
    *=*) ;;
    *) die "--label takes key=value (e.g. --label us26-improve=skills), got '$1'";;
  esac
  local k="${1%%=*}" v="${1#*=}"
  printf '%s' "$k" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._/-]*$' || die "label key '$k' is not [A-Za-z0-9][A-Za-z0-9._/-]*"
  case "$v" in *[,\"\'\\[:space:]]*) die "label value '$v' holds a comma, space, quote or backslash";; esac
  SRG_LABEL_ARGS+=("--label=$k=$v")
}

# srg_labels_init SKILL: the skill label, then the labels of SRG_DOCKER_LABEL
srg_labels_init() {
  SRG_LABEL_ARGS=("--label=security-rule-generator.skill=$1")
  local l
  for l in $(printf '%s' "${SRG_DOCKER_LABEL:-}" | tr ',' ' '); do srg_label_add "$l"; done
}

# srg_max_set N: validate a container cap (from SRG_MAX_CONTAINERS or --max-parallel)
srg_max_set() {
  case "$1" in ''|*[!0-9]*) die "--max-parallel / SRG_MAX_CONTAINERS takes a number of containers (0 = no cap), got '$1'";; esac
  SRG_MAX_CONTAINERS="$1"; export SRG_MAX_CONTAINERS
}

srg_slot_dir() { printf '%s' "${SRG_SLOT_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/security-rule-generator/slots}"; }

# srg_slot_acquire: hold one of SRG_MAX_CONTAINERS slots (no-op without a cap); sets SRG_SLOT_HELD
srg_slot_acquire() {
  local max="${SRG_MAX_CONTAINERS:-0}" dir waited=0 limit="${SRG_SLOT_WAIT:-1800}" i s pid
  case "$max" in ''|*[!0-9]*) srg_die "SRG_MAX_CONTAINERS takes a number of containers (0 = no cap), got '$max'";; esac
  [ "$max" -gt 0 ] || return 0
  dir="$(srg_slot_dir)"
  mkdir -p "$dir" || srg_die "cannot create the container slot dir $dir; set SRG_SLOT_DIR to a writable dir."
  while :; do
    i=1
    while [ "$i" -le "$max" ]; do
      s="$dir/$i"
      if mkdir "$s" 2>/dev/null; then
        echo "$$" > "$s/pid"; SRG_SLOT_HELD="$s"; return 0
      fi
      pid="$(cat "$s/pid" 2>/dev/null || true)"
      # a slot with a dead owner, or with no pid for over a minute (owner killed between mkdir and echo), is free
      if { [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; } || { [ -z "$pid" ] && [ -n "$(find "$s" -maxdepth 0 -mmin +1 2>/dev/null)" ]; }; then
        rm -rf "$s"; continue
      fi
      i=$((i + 1))
    done
    [ "$waited" -ge "$limit" ] && srg_die "no free container slot after ${limit}s: $max container(s) already run through these wrappers (SRG_MAX_CONTAINERS=$max, slots in $dir)."
    sleep 1; waited=$((waited + 1))
  done
}

srg_slot_release() { [ -n "$SRG_SLOT_HELD" ] && rm -rf "$SRG_SLOT_HELD"; SRG_SLOT_HELD=""; return 0; }

# srg_docker_run ARGS...: start the container with the labels, inside a slot when a cap is set
srg_docker_run() {
  local rc
  srg_slot_acquire
  docker run ${SRG_LABEL_ARGS[@]+"${SRG_LABEL_ARGS[@]}"} "$@"
  rc=$?
  srg_slot_release
  return "$rc"
}

# srg_wrapper_opts ARGS...: take --label K=V and --max-parallel N out of ARGS (anywhere); the rest is in SRG_REST
srg_wrapper_opts() {
  SRG_REST=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --label|--max-parallel)
        [ $# -ge 2 ] || die "$1 needs a value"
        if [ "$1" = --label ]; then srg_label_add "$2"; else srg_max_set "$2"; fi
        shift 2;;
      *) SRG_REST+=("$1"); shift;;
    esac
  done
}
