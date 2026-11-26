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
#   --api-key-file FILE      provider key file, mounted read-only into the container
#
# Example (an Anthropic model):
#   scripts/live_run.sh --model anthropic:<model-id> --api-key-file ~/.secrets/anthropic.key \
#     --input CVE-2021-44228 --out <evidence dir>
#
# Output in DIR: preflight.txt, result.json, run.stderr.txt, model.json (Ollama tag and
# digest), compile.txt (one "<exit> <PASS|FAIL> <rule>" line per rule), rules/, work/
# (with report.md when the run wrote one) and summary.md.
#
# The run uses no Docker socket: labs are skipped, so the status is at most PARTIAL.
# Exit: 0 the run reached a final report and every produced rule compiled with -Werror,
#       1 usage or environment error, 2 the model preflight failed,
#       3 the run ended without a final report, 4 a produced rule failed to compile.
set -euo pipefail

die() { echo "Error: $*" >&2; exit 1; }
MODEL=""; INPUT="CVE-2021-44228"; SKILL="mmt-rule-generator"; OUT=""; IMAGE="secrulegen:dev"
BASE_URL=""; NUM_CTX="32768"; CONTEXT_WINDOW=""; KEY_FILE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --model|--input|--skill|--out|--image|--base-url|--num-ctx|--context-window|--api-key-file)
      [ $# -ge 2 ] || die "$1 needs a value. Run '$0 --help' for usage."
      case "$1" in
        --model) MODEL="$2";; --input) INPUT="$2";; --skill) SKILL="$2";; --out) OUT="$2";;
        --image) IMAGE="$2";; --base-url) BASE_URL="$2";; --num-ctx) NUM_CTX="$2";;
        --context-window) CONTEXT_WINDOW="$2";; --api-key-file) KEY_FILE="$2";;
      esac
      shift 2;;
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
      -e "SECRULEGEN_NUM_CTX=$NUM_CTX")
[ -z "$BASE_URL" ] || args+=(-e "SECRULEGEN_BASE_URL=$BASE_URL")
[ -z "$CONTEXT_WINDOW" ] || args+=(-e "SECRULEGEN_CONTEXT_WINDOW=$CONTEXT_WINDOW")
if [ -n "$KEY_FILE" ]; then
  args+=(-v "$(cd "$(dirname "$KEY_FILE")" && pwd)/$(basename "$KEY_FILE"):/run/secrets/model.key:ro"
         -e "SECRULEGEN_API_KEY_FILE=/run/secrets/model.key")
fi

COMMAND="secrulegen run $SKILL '$INPUT' --unattended --json --model $MODEL --work /out/work"
echo "image:   $IMAGE"
echo "command: $COMMAND"
echo "out:     $OUT"

set +e
docker run "${args[@]}" --entrypoint bash "$IMAGE" -s <<'INNER'
set -u
cd "$SECRULEGEN_CHECKOUT"

case "$LIVE_MODEL" in
  ollama:*)
    python3 - "$SECRULEGEN_BASE_URL" "${LIVE_MODEL#ollama:}" >/out/model.json <<'PY'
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
  *) printf '{"provider": "%s", "tag": "%s"}\n' "${LIVE_MODEL%%:*}" "${LIVE_MODEL#*:}" >/out/model.json;;
esac

secrulegen preflight --model "$LIVE_MODEL" >/out/preflight.txt 2>&1
preflight=$?
cat /out/preflight.txt
[ "$preflight" = 0 ] || exit 2

secrulegen run "$LIVE_SKILL" "$LIVE_INPUT" --unattended --json --model "$LIVE_MODEL" --work /out/work \
  >/out/result.json 2>/out/run.stderr.txt
echo "run_exit=$?"

# Compile every rule the run produced with -Werror. compile_rule exits 0 even when gcc
# fails, so the verdict comes from the .so and the log, as in the skills' test_rule.sh.
mkdir -p /out/rules
: >/out/compile.txt
verdict=0
while IFS= read -r rule; do
  [ -n "$rule" ] || continue
  cp "$rule" /out/rules/
  tmp="$(mktemp -d)"
  ( cd "$tmp" && "$SECRULEGEN_CHECKOUT/compile_rule" "$tmp/rule.so" "$rule" "-Werror" ) >"$tmp/compile.log" 2>&1
  code=$?
  if [ -f "$tmp/rule.so" ] && ! grep -qE 'ERROR_SEC|HALT_SEC|warning:|error:' "$tmp/compile.log"; then
    echo "$code PASS $rule" >>/out/compile.txt
  else
    echo "$code FAIL $rule" >>/out/compile.txt
    cp "$tmp/compile.log" "/out/rules/$(basename "$rule").compile.log"
    verdict=4
  fi
done < <(python3 -c 'import json; print("\n".join(json.load(open("/out/result.json"))["rules"]))')
cat /out/compile.txt
exit "$verdict"
INNER
inner=$?
set -e

status="NO_RESULT"
[ "$inner" = 2 ] && status="PREFLIGHT_FAILED"
report=""
if [ -s "$OUT/result.json" ]; then
  # result.json gives the status and report_path; report_path is a container path under /out/.
  parsed="$(docker run --rm -i --entrypoint python3 "$IMAGE" -c 'import json,sys; r=json.load(sys.stdin); print(r["status"]); print(r.get("report_path") or "")' <"$OUT/result.json")"
  status="$(printf '%s\n' "$parsed" | sed -n 1p)"
  report_path="$(printf '%s\n' "$parsed" | sed -n 2p)"
  case "$report_path" in
    /out/?*) [ -f "$OUT/${report_path#/out/}" ] && report="${report_path#/out/}";;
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
  echo "- Command (in the container, no Docker socket): \`$COMMAND\`"
  echo "- Final status: $status"
  echo "- report.md: ${report:-not produced}"
  echo
  echo "## Rules compiled with -Werror by this script"
  echo
  if [ -s "$OUT/compile.txt" ]; then
    echo "| compile_rule exit | Verdict | Rule |"
    echo "|---|---|---|"
    while read -r code verdict rule; do echo "| $code | $verdict | \`rules/$(basename "$rule")\` |"; done <"$OUT/compile.txt"
  else
    echo "The run produced no rule."
  fi
} >"$OUT/summary.md"
cat "$OUT/summary.md"

[ "$inner" = 2 ] && exit 2
[ "$inner" = 4 ] && exit 4
case "$status" in COMPLETE|PARTIAL|BLOCKED|WONT_FIX) exit 0;; *) exit 3;; esac
