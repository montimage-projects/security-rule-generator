#!/usr/bin/env bash
# check_image.sh — verify the secrulegen container image without any model.
#
# Checks, inside the image:
#   list      'secrulegen list' shows the six skills
#   doctor    'secrulegen doctor' finds the baked mmt-security checkout, its engine
#             binaries and MMT-DPI (it exits 2 without a Docker socket: labs are skipped)
#   skills    a scripted agent run cannot write under /skills, with its shell or its file tools
#   cyberlab  the skills' own probe (cyberlab_deps.sh) finds the baked checkout
#   compile   compile_rule builds a stock rule with -Werror
#   push      no GitHub credentials: 'gh auth status' fails
#
# Usage: scripts/check_image.sh [IMAGE]        (default: secrulegen:dev)
# Exit: 0 every check passed, 1 a check failed or Docker is missing.
set -euo pipefail

case "${1:-}" in
  -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
esac
IMAGE="${1:-secrulegen:dev}"
command -v docker >/dev/null 2>&1 || { echo "Error: docker is not on PATH. Install Docker and retry." >&2; exit 1; }
docker image inspect "$IMAGE" >/dev/null 2>&1 \
  || { echo "Error: image $IMAGE not found. Build it first: docker build -t $IMAGE ." >&2; exit 1; }

docker run --rm -i --entrypoint bash "$IMAGE" -s <<'INNER'
set -u
failed=0
pass() { echo "PASS $1  $2"; }
fail() { echo "FAIL $1  $2"; failed=1; }

skills="$(secrulegen list --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
[ "$skills" = 6 ] && pass list "6 skills" || fail list "expected 6 skills, got $skills"

doctor="$(secrulegen doctor --json)"; code=$?
state() { printf '%s' "$doctor" | python3 -c 'import json,sys; print({c["name"]: c["ok"] for c in json.load(sys.stdin)["checks"]}[sys.argv[1]])' "$1"; }
ok=1
for check in "skills" "mmt-security checkout" "engine binaries" "MMT-DPI" "python3" "xmllint" "cyberlab"; do
  [ "$(state "$check")" = True ] || { ok=0; echo "     doctor: '$check' is not ok"; }
done
[ "$ok" = 1 ] && [ "$code" != 1 ] && pass doctor "required dependencies present (exit $code)" || fail doctor "exit $code"

before="$(cat /skills/mmt-rule-generator/SKILL.md | sha256sum)"
/opt/secrulegen/bin/python - <<'PY' >/dev/null 2>&1
import tempfile
from secrulegen import RuleAgent
from secrulegen.testing import say, scripted_model, tool_call

skill = "/skills/mmt-rule-generator"
script = [
    tool_call("execute", command=f"touch {skill}/probe; echo x >> {skill}/SKILL.md"),
    tool_call("write_file", file_path=f"{skill}/probe", content="x"),
    tool_call("edit_file", file_path=f"{skill}/SKILL.md", old_string="# MMT Rule Generator", new_string="# Changed"),
    say("done"),
]
with RuleAgent(scripted_model(script), work_dir=tempfile.mkdtemp()) as agent:
    agent.run("mmt-rule-generator", "probe")
PY
probe_exit=$?
if [ "$probe_exit" != 0 ]; then
  fail skills "the scripted agent probe did not run (exit $probe_exit)"
elif [ -e /skills/mmt-rule-generator/probe ] || [ "$(cat /skills/mmt-rule-generator/SKILL.md | sha256sum)" != "$before" ]; then
  fail skills "the agent (user $(id -un)) changed /skills"
else
  pass skills "the agent (user $(id -un)) cannot write under /skills with its shell or its file tools"
fi

probe="$(/skills/mmt-rule-generator/scripts/cyberlab_deps.sh probe --repo "$SECRULEGEN_CHECKOUT")"
case "$probe" in "local checkout: "*) pass cyberlab "$probe";; *) fail cyberlab "$probe";; esac

tmp="$(mktemp -d)"
rule="$(ls "$SECRULEGEN_CHECKOUT"/rules/1.*.xml | head -1)"
( cd "$tmp" && "$SECRULEGEN_CHECKOUT/compile_rule" "$tmp/rule.so" "$rule" "-Werror" ) >"$tmp/compile.log" 2>&1
if [ -f "$tmp/rule.so" ] && ! grep -qE 'ERROR_SEC|HALT_SEC|warning:|error:' "$tmp/compile.log"; then
  pass compile "$(basename "$rule") built with -Werror"
else
  fail compile "$(basename "$rule")"; sed -n '1,20p' "$tmp/compile.log"
fi

if gh auth status >/dev/null 2>&1; then fail push "gh is authenticated"; else pass push "gh has no credentials"; fi

[ "$failed" = 0 ] && echo "RESULT PASS" || echo "RESULT FAIL"
exit "$failed"
INNER
