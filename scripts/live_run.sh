#!/usr/bin/env bash
# live_run.sh — run one unattended skill run with a real model in the container image and
# keep the evidence: the JSON result, report.md, the rules, and a compile check done by this
# script (not by the model) on every rule the run produced.
#
# Usage:
#   scripts/live_run.sh --model PROVIDER:MODEL [options]
#
# Options:
#   --model PROVIDER:MODEL   required, e.g. anthropic:<model>, ollama:<tag>, openai:<served-name>
#   --input TEXT             the skill input (default: CVE-2021-44228)
#   --skill NAME             the skill to run (default: mmt-rule-generator)
#   --out DIR                evidence directory, created (default: live-run-<timestamp>)
#   --image IMAGE            container image (default: secrulegen:dev)
#   --base-url URL           model endpoint: Ollama (default http://host.docker.internal:11434)
#                            or an OpenAI-compatible server
#   --num-ctx TOKENS         Ollama context window (default: 32768)
#   --context-window TOKENS  context window of an OpenAI-compatible model
#   --max-tokens TOKENS      output tokens of one model call (default: secrulegen's, see docs/api.md)
#   --request-timeout SECONDS  time limit of one model call (default: secrulegen's, see docs/api.md)
#   --api-key-file FILE      provider key file, mounted read-only into the container
#   --docker-socket          mount the host Docker socket so cyberlab labs run (see below)
#
# Example (an Anthropic model):
#   scripts/live_run.sh --model anthropic:<model-id> --api-key-file ~/.secrets/anthropic.key \
#     --input CVE-2021-44228 --out <evidence dir>
#
# Output in DIR: preflight.txt, result.json, run.stderr.txt, model.json (Ollama tag and
# digest), compile.txt (one "<exit> <PASS|FAIL> <rule>" line per rule result.json lists), rules/,
# work/ (with report.md when the run wrote one), checkout-changes/ (every file the run added or
# changed in the mmt-security checkout: rules, check/ files, lab and pcap files, found with git
# against the commit at the start of the run, whatever the run's status), checkout-changes.txt
# (their paths), compile-unlisted.txt (the rules/*.xml files among them that result.json does not
# list, compiled with -Werror; their verdict does not change the exit code) and summary.md, which
# gives the status the model reported and the status secrulegen checked (checked_status in
# result.json, see docs/api.md) and lists the kept files.
#
# Without --docker-socket the run uses no Docker socket: labs are skipped, so the status is at
# most PARTIAL; for mmt-rule-generator secrulegen enforces this in checked_status (its docker
# check fails). With --docker-socket the host socket is mounted, which gives the container, and
# so the agent, root on the Docker host. Lab containers resolve bind mounts on the host, so the
# script copies the image's mmt-security checkout and cyberlab into DIR and mounts DIR at the
# same absolute path inside the container (DIR must be on a path the Docker host can share).
# It then runs "secrulegen doctor" and stops before any model call unless doctor exits 0;
# doctor.txt and docker-before.txt / docker-after.txt (containers and networks) are kept.
# Exit: 0 the run reached a final report and every produced rule compiled with -Werror,
#       1 usage or environment error, 2 the model preflight failed,
#       3 the run ended without a final report, 4 a produced rule failed to compile,
#       5 --docker-socket: doctor did not exit 0 (no model call was made).
set -euo pipefail

die() { echo "Error: $*" >&2; exit 1; }
MODEL=""; INPUT="CVE-2021-44228"; SKILL="mmt-rule-generator"; OUT=""; IMAGE="secrulegen:dev"
BASE_URL=""; NUM_CTX="32768"; CONTEXT_WINDOW=""; MAX_TOKENS=""; REQUEST_TIMEOUT=""; KEY_FILE=""; SOCKET=0
while [ $# -gt 0 ]; do
  case "$1" in
    --model|--input|--skill|--out|--image|--base-url|--num-ctx|--context-window|--max-tokens|--request-timeout|--api-key-file)
      [ $# -ge 2 ] || die "$1 needs a value. Run '$0 --help' for usage."
      case "$1" in
        --model) MODEL="$2";; --input) INPUT="$2";; --skill) SKILL="$2";; --out) OUT="$2";;
        --image) IMAGE="$2";; --base-url) BASE_URL="$2";; --num-ctx) NUM_CTX="$2";;
        --context-window) CONTEXT_WINDOW="$2";; --api-key-file) KEY_FILE="$2";;
        --max-tokens) MAX_TOKENS="$2";; --request-timeout) REQUEST_TIMEOUT="$2";;
      esac
      shift 2;;
    --docker-socket) SOCKET=1; shift;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done
[ -n "$MODEL" ] || die "--model PROVIDER:MODEL is required. Run '$0 --help' for usage."
command -v docker >/dev/null 2>&1 || die "docker is not on PATH. Install Docker and retry."
docker image inspect "$IMAGE" >/dev/null 2>&1 || die "image $IMAGE not found. Build it first: docker build -t $IMAGE ."
[ -z "$KEY_FILE" ] || [ -r "$KEY_FILE" ] || die "cannot read --api-key-file $KEY_FILE"
case "$MODEL" in ollama:*) [ -n "$BASE_URL" ] || BASE_URL="http://host.docker.internal:11434";; esac

OUT="${OUT:-live-run-$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

args=(--rm -i --add-host=host.docker.internal:host-gateway -v "$OUT:/out"
      -e "LIVE_MODEL=$MODEL" -e "LIVE_INPUT=$INPUT" -e "LIVE_SKILL=$SKILL"
      -e "SECRULEGEN_NUM_CTX=$NUM_CTX" -e "LIVE_SOCKET=$SOCKET")
WORK_DIR="/out/work"
SOCKET_NOTE="no Docker socket"
if [ "$SOCKET" = 1 ]; then
  # Copy the checkout (with its engine binaries) and cyberlab out of the image, then mount DIR at
  # its own absolute path so lab containers started through the host daemon see the same files.
  [ ! -e "$OUT/mmt-security" ] && [ ! -e "$OUT/cyberlab" ] || die "$OUT already holds mmt-security/ or cyberlab/; use a new --out"
  cid="$(docker create "$IMAGE")"
  trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
  docker cp -q "$cid:/home/agent/mmt-security" "$OUT/mmt-security"
  docker cp -q "$cid:/opt/cyberlab" "$OUT/cyberlab"
  docker rm -f "$cid" >/dev/null
  trap - EXIT
  # The socket's group as the container sees it (host stat output differs between macOS and Linux).
  sock_gid="$(docker run --rm -v /var/run/docker.sock:/var/run/docker.sock --entrypoint stat "$IMAGE" -c %g /var/run/docker.sock)"
  args+=(-v /var/run/docker.sock:/var/run/docker.sock --group-add "$sock_gid" -v "$OUT:$OUT"
         -e "SECRULEGEN_CHECKOUT=$OUT/mmt-security" -e "CYBERLAB_DIR=$OUT/cyberlab")
  WORK_DIR="$OUT/work"
  SOCKET_NOTE="host Docker socket mounted"
  { docker ps -a --format '{{.ID}} {{.Names}} {{.Image}} {{.Status}}'; echo; docker network ls --format '{{.ID}} {{.Name}}'; } >"$OUT/docker-before.txt"
fi
args+=(-e "LIVE_WORK=$WORK_DIR")
[ -z "$BASE_URL" ] || args+=(-e "SECRULEGEN_BASE_URL=$BASE_URL")
[ -z "$CONTEXT_WINDOW" ] || args+=(-e "SECRULEGEN_CONTEXT_WINDOW=$CONTEXT_WINDOW")
[ -z "$MAX_TOKENS" ] || args+=(-e "SECRULEGEN_MAX_TOKENS=$MAX_TOKENS")
[ -z "$REQUEST_TIMEOUT" ] || args+=(-e "SECRULEGEN_REQUEST_TIMEOUT=$REQUEST_TIMEOUT")
if [ -n "$KEY_FILE" ]; then
  args+=(-v "$(cd "$(dirname "$KEY_FILE")" && pwd)/$(basename "$KEY_FILE"):/run/secrets/model.key:ro"
         -e "SECRULEGEN_API_KEY_FILE=/run/secrets/model.key")
fi

COMMAND="secrulegen run $SKILL '$INPUT' --unattended --json --model $MODEL --work $WORK_DIR"
[ "$SOCKET" = 0 ] || COMMAND="$COMMAND --checkout $OUT/mmt-security"
echo "image:   $IMAGE"
echo "command: $COMMAND"
echo "out:     $OUT"

set +e
docker run "${args[@]}" --entrypoint bash "$IMAGE" -s <<'INNER'
set -u
OUT_DIR="${LIVE_OUT_DIR:-/out}"
cd "$SECRULEGEN_CHECKOUT"

case "$LIVE_MODEL" in
  ollama:*)
    python3 - "$SECRULEGEN_BASE_URL" "${LIVE_MODEL#ollama:}" >"$OUT_DIR/model.json" <<'PY'
import json, sys, urllib.request
url, tag = sys.argv[1].rstrip("/"), sys.argv[2]
info = {"provider": "ollama", "tag": tag, "digest": None}
try:
    with urllib.request.urlopen(f"{url}/api/tags", timeout=20) as response:
        for model in json.load(response).get("models", []):
            if model.get("name") in {tag, f"{tag}:latest"}:
                info["digest"] = model.get("digest")
except OSError as exc:
    info["error"] = str(exc)
print(json.dumps(info, indent=2))
PY
    ;;
  *) printf '{"provider": "%s", "tag": "%s"}\n' "${LIVE_MODEL%%:*}" "${LIVE_MODEL#*:}" >"$OUT_DIR/model.json";;
esac

if [ "$LIVE_SOCKET" = 1 ]; then
  secrulegen doctor --checkout "$SECRULEGEN_CHECKOUT" --work "$LIVE_WORK" >"$OUT_DIR/doctor.txt" 2>&1
  doctor=$?
  cat "$OUT_DIR/doctor.txt"
  echo "doctor_exit=$doctor" >>"$OUT_DIR/doctor.txt"
  [ "$doctor" = 0 ] || exit 5
fi

secrulegen preflight --model "$LIVE_MODEL" >"$OUT_DIR/preflight.txt" 2>&1
preflight=$?
cat "$OUT_DIR/preflight.txt"
[ "$preflight" = 0 ] || exit 2

# The commit the checkout is at before the run: what the run adds or changes is found against it.
start_commit="$(git -c safe.directory='*' rev-parse HEAD 2>/dev/null || true)"
# Untracked files already there before the run are kept only if the run modifies them.
run_start="$(mktemp)"
git -c safe.directory='*' ls-files --others --exclude-standard 2>/dev/null >"$run_start.untracked"

checkout_arg=()
[ "$LIVE_SOCKET" = 0 ] || checkout_arg=(--checkout "$SECRULEGEN_CHECKOUT")
secrulegen run "$LIVE_SKILL" "$LIVE_INPUT" --unattended --json --model "$LIVE_MODEL" --work "$LIVE_WORK" \
  ${checkout_arg[@]+"${checkout_arg[@]}"} >"$OUT_DIR/result.json" 2>"$OUT_DIR/run.stderr.txt"
echo "run_exit=$?"

# Keep every file the run added or changed in the checkout (committed, modified or untracked),
# whatever the run's status: without --docker-socket the checkout disappears with the container.
mkdir -p "$OUT_DIR/checkout-changes"
: >"$OUT_DIR/checkout-changes.txt"
while IFS= read -r -d '' rel; do
  [ -f "$rel" ] && [ ! -L "$rel" ] || continue
  if grep -Fxq -- "$rel" "$run_start.untracked" && [ ! "$rel" -nt "$run_start" ]; then continue; fi
  mkdir -p "$OUT_DIR/checkout-changes/$(dirname "$rel")"
  cp "$rel" "$OUT_DIR/checkout-changes/$rel"
  printf '%s\n' "$rel" >>"$OUT_DIR/checkout-changes.txt"
done < <({
  [ -z "$start_commit" ] ||
    git -c safe.directory='*' -c core.fileMode=false diff --name-only -z --no-renames --diff-filter=d "$start_commit" 2>/dev/null
  git -c safe.directory='*' ls-files --others --exclude-standard -z 2>/dev/null
} | sort -zu)

# Compile a rule with -Werror. compile_rule exits 0 even when gcc fails, so the verdict comes
# from the .so and the log, as in the skills' test_rule.sh. Sets cc_code, cc_verdict, cc_log.
compile_check() {
  local tmp
  tmp="$(mktemp -d)"
  ( cd "$tmp" && "$SECRULEGEN_CHECKOUT/compile_rule" "$tmp/rule.so" "$1" "-Werror" ) >"$tmp/compile.log" 2>&1
  cc_code=$?
  cc_log="$tmp/compile.log"
  if [ -f "$tmp/rule.so" ] && ! grep -qE 'ERROR_SEC|HALT_SEC|warning:|error:' "$cc_log"; then
    cc_verdict=PASS
  else
    cc_verdict=FAIL
  fi
}

# The rules the run lists in result.json (none when there is no result or no rule list).
listed="$(python3 -c '
import json, sys
try:
    with open(sys.argv[1]) as f:
        r = json.load(f)
except (OSError, ValueError):
    r = {}
rules = r.get("rules") if isinstance(r, dict) else None
print("\n".join(str(rule) for rule in rules or []))
' "$OUT_DIR/result.json")"

# Compile every rule the run listed; a failure sets the exit code to 4.
mkdir -p "$OUT_DIR/rules"
: >"$OUT_DIR/compile.txt"
verdict=0
while IFS= read -r rule; do
  [ -n "$rule" ] || continue
  cp "$rule" "$OUT_DIR/rules/"
  compile_check "$rule"
  echo "$cc_code $cc_verdict $rule" >>"$OUT_DIR/compile.txt"
  if [ "$cc_verdict" = FAIL ]; then
    cp "$cc_log" "$OUT_DIR/rules/$(basename "$rule").compile.log"
    verdict=4
  fi
done <<<"$listed"
cat "$OUT_DIR/compile.txt"

# Compile the rule files the run added or changed but did not list; they do not change the exit code.
: >"$OUT_DIR/compile-unlisted.txt"
while IFS= read -r rel; do
  case "$rel" in rules/*/*) continue;; rules/*.xml) ;; *) continue;; esac
  ! printf '%s\n' "$listed" | grep -Fxq -- "$SECRULEGEN_CHECKOUT/$rel" || continue
  compile_check "$SECRULEGEN_CHECKOUT/$rel"
  echo "$cc_code $cc_verdict $rel" >>"$OUT_DIR/compile-unlisted.txt"
  [ "$cc_verdict" = PASS ] || cp "$cc_log" "$OUT_DIR/checkout-changes/$rel.compile.log"
done <"$OUT_DIR/checkout-changes.txt"
cat "$OUT_DIR/compile-unlisted.txt"
exit "$verdict"
INNER
inner=$?
set -e

if [ "$SOCKET" = 1 ]; then
  { docker ps -a --format '{{.ID}} {{.Names}} {{.Image}} {{.Status}}'; echo; docker network ls --format '{{.ID}} {{.Name}}'; } >"$OUT/docker-after.txt"
fi
status="NO_RESULT"
checked=""
[ "$inner" = 2 ] && status="PREFLIGHT_FAILED"
[ "$inner" = 5 ] && status="DOCTOR_FAILED"
report=""
if [ -s "$OUT/result.json" ]; then
  # result.json gives the status and report_path; report_path is a container path under /out/
  # (or under DIR itself with --docker-socket).
  parsed="$(docker run --rm -i --entrypoint python3 "$IMAGE" -c '
import json, sys
r = json.load(sys.stdin)
print(r["status"])
print(r.get("report_path") or "")
failed = "; ".join(c["name"] + " (" + " ".join(str(c["detail"]).split()) + ")" for c in r.get("checks") or [] if c.get("passed") is False)
print((r.get("checked_status") or "") + (", failed: " + failed if failed else ""))
' <"$OUT/result.json")"
  status="$(printf '%s\n' "$parsed" | sed -n 1p)"
  report_path="$(printf '%s\n' "$parsed" | sed -n 2p)"
  checked="$(printf '%s\n' "$parsed" | sed -n 3p)"
  case "$report_path" in
    /out/?*) [ -f "$OUT/${report_path#/out/}" ] && report="${report_path#/out/}";;
    "$OUT"/?*) [ -f "$report_path" ] && report="${report_path#"$OUT"/}";;
  esac
fi
{
  echo "# Live run: $SKILL, $MODEL"
  echo
  echo "- Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "- Image: $IMAGE ($(docker image inspect --format '{{.Id}}' "$IMAGE"))"
  echo "- Model: $MODEL"
  [ -f "$OUT/model.json" ] && echo "- Model details: $(tr -d '\n' <"$OUT/model.json" | tr -s ' ')"
  case "$MODEL" in
    ollama:*) echo "- Context window: num_ctx=$NUM_CTX${CONTEXT_WINDOW:+, context_window=$CONTEXT_WINDOW}";;
    *) [ -z "$CONTEXT_WINDOW" ] || echo "- Context window: context_window=$CONTEXT_WINDOW";;
  esac
  echo "- Model call limits: max_tokens=${MAX_TOKENS:-default}, request_timeout=${REQUEST_TIMEOUT:-default}"
  echo "- Command (in the container, $SOCKET_NOTE): \`$COMMAND\`"
  [ ! -f "$OUT/doctor.txt" ] || echo "- doctor: $(grep -o 'doctor_exit=[0-9]*' "$OUT/doctor.txt")"
  echo "- Reported status: $status"
  echo "- Checked status: ${checked:-not checked (only a reported COMPLETE of mmt-rule-generator is checked)}"
  echo "- report.md: ${report:-not produced}"
  echo
  echo "## Rules compiled with -Werror by this script"
  echo
  if [ -s "$OUT/compile.txt" ]; then
    echo "| compile_rule exit | Verdict | Rule |"
    echo "|---|---|---|"
    while read -r code verdict rule; do echo "| $code | $verdict | \`rules/$(basename "$rule")\` |"; done <"$OUT/compile.txt"
  elif [ -s "$OUT/compile-unlisted.txt" ]; then
    echo "The run listed no rule."
  else
    echo "The run produced no rule."
  fi
  if [ -s "$OUT/compile-unlisted.txt" ]; then
    echo
    echo "## Rule files the run did not list"
    echo
    echo "Found in the checkout, not listed in result.json; compiled with -Werror by this script. Their verdict does not change the exit code."
    echo
    echo "| compile_rule exit | Verdict | Rule |"
    echo "|---|---|---|"
    while read -r code verdict rule; do echo "| $code | $verdict | \`checkout-changes/$rule\` |"; done <"$OUT/compile-unlisted.txt"
  fi
  echo
  echo "## Files the run added or changed in the checkout"
  echo
  kept=0
  if [ -f "$OUT/checkout-changes.txt" ]; then
    while IFS= read -r rel; do
      [ -n "$rel" ] || continue
      # A top-level rules/*.xml file the inner block did not put in compile-unlisted.txt is one
      # result.json lists: the rules table above shows it already.
      listed_rule=0
      case "$rel" in
        rules/*/*) ;;
        rules/*.xml)
          if [ -f "$OUT/compile-unlisted.txt" ]; then
            listed_rule=1
            while read -r _ _ rule; do
              [ "$rule" != "$rel" ] || listed_rule=0
            done <"$OUT/compile-unlisted.txt"
          fi
          ;;
      esac
      [ "$listed_rule" = 0 ] || continue
      echo "- \`checkout-changes/$rel\`"
      kept=1
    done <"$OUT/checkout-changes.txt"
  fi
  [ "$kept" = 1 ] || echo "None."
} >"$OUT/summary.md"
cat "$OUT/summary.md"

[ "$inner" = 2 ] && exit 2
[ "$inner" = 5 ] && exit 5
[ "$inner" = 4 ] && exit 4
case "$status" in COMPLETE|PARTIAL|BLOCKED|WONT_FIX) exit 0;; *) exit 3;; esac
