# Integration, regression and pull request

Read parts 1–2 in Step 7 and part 3 in Step 9. Integration starts only after Step 6 ended with `RESULT PASS` from `scripts/test_rule.sh`. Parts 1 and 2 always run; part 3 (PR) runs only when authorized.

## How the `check/` harness compares

`make _check.<name>` runs `./mmt_sec_standalone -t check/pcap/<name>.pcap` from the repo root with **every** compiled `rules/*.so` and diffs **all** alerts (columns 5+) against `check/expect/<name>.csv` (its `grep -e ""` matches every line). Consequences:

- An expect file holds the alerts of every compiled rule for that pcap, in output order. Never hand-edit or append to it; never copy `/tmp/mmt-security-result.csv` into it (that file lacks columns 1–4).
- Unrelated stock-rule alerts belong in the expect file too: an existing rule that fires on your new pcap (e.g. rule 56's SYN-flood heuristic on a short lab handshake) is expected output, not an error. If its alert is a false positive for that traffic, that is a stock-rule problem to report, not something to hide.
- An expect written while most `rules/*.so` are missing holds only the compiled rules' alerts and goes stale the moment the rest are built: `add_check.sh` warns in that state — build the rules first (`make sample_rules`), or refresh the stale file later with `add_check.sh --regen`.
- A new rule that fires on **any** existing check pcap makes that test fail until its alerts are registered or the rule is fixed.
- The harness writes fixed `/tmp/mmt-security*.csv` files: never run two harness runs at once.
- Do **not** run `make check` or `make _prepare`: they relink `compile_rule` and the relink can fail (missing `-l:libmmt_core.so`) and delete the binary. Rebuild with `make compile_rule LIBS="-ldl -lpthread -lxml2 -l:libmmt_tcpip.so -l:libmmt_core.so"` if it is missing. `make check` is not a reliable full-suite gate anyway: in a working checkout it stops at the first pre-existing failure (e.g. an uncompilable untracked rule) and never reaches the rest — the per-entry `make _check.<name>` is the gate.

## 1. Register the rule's evidence pcap

Run `scripts/add_check.sh`. It compiles `rules/<id>.*.xml`, warns when most `rules/*.so` are missing (the expect it writes then goes stale), regenerates the expect file from the full output, refuses when other rules' alerts differ from the old file (a pre-existing failure it must not hide — or a stale expect, which `--regen` rewrites), and requires `make _check.<name>` to print `=> OK`.

| Evidence pcap | Command |
|---|---|
| already in `check/pcap/` | `$S/add_check.sh --id <id> --pcap check/pcap/<name>.pcap` |
| lab or downloaded (trimmed, see `research-and-evidence.md`) | `$S/add_check.sh --id <id> --pcap <file> --name <id>.<short_name>` |
| refresh a stale expect | `$S/add_check.sh --id <id> --pcap check/pcap/<name>.pcap --regen` |
| attached default-benign-set scenario (`lab-traffic.md`, *Default benign set*) | `$S/add_check.sh --id <id> --pcap check/lab/benign-noise/out/<scenario>.pcap --name benign-noise.<scenario> --benign` |
| the rule's own benign trace | `$S/add_check.sh --id <id> --pcap <lab>/out/benign.pcap --name <id>.<short_name>_benign --benign` |

With `--benign` the gate is inverted: the rule must raise 0 alerts, any alert fails (exit 2) and nothing is registered, and the PASS line reads `rule <id> raised 0 alerts on the benign trace`. Otherwise done when it prints `PASS check/expect/<name>.csv: N line(s) for rule <id> added`. The line also says what was verified for the other rules: `unchanged (verified against previous expect)`, `regenerated` under `--regen`, or `as compiled` when there was no previous expect — it never claims other rules were checked when they were not. If it prints `FAIL pre-existing`, register a separate copy with `--name <id>.<short_name>` and list the pre-existing failure in the report; if the old expect went stale instead, re-run with `--regen` and report the rule ids it accepted.

## 2. Regression against the baseline, and classify new failures

```bash
$S/regression.sh --out "$WORK/regression-after.txt"
comm -13 <(cut -d' ' -f1 "$WORK/regression-baseline.txt" | sort) <(cut -d' ' -f1 "$WORK/regression-after.txt" | sort)
```

Each line of the `--out` file is `<pcap name> <rule ids in the diff>`. For every **new** failing name:

1. If the ids are exactly `<id>` (only the new rule differs), inspect its alerts on that pcap: `grep ',<id>,' /tmp/mmt-security-res.csv` right after `make -s _check.<name>`.
2. If the alert is a true detection of the attack class (e.g. a SYN-with-data rule firing on another pcap that has SYN data), register it: `$S/add_check.sh --id <id> --pcap check/pcap/<name>.pcap`. List it in the report as "also detects in <name>".
3. If the alert is a false positive, fix the rule (Step 6 loop) and re-run Step 7 from part 1.
4. If other ids appear, the change broke something else: stop and report it.

Done when `comm` prints nothing after the registrations, or every remaining name is explained in the report. Failures present in the baseline are pre-existing: list them, do not fix them in this PR.

## 3. Branch, commit, pull request

Only when parts 1–2 are done, every check passed, `grep -qx 'PR: yes' "$WORK/brief.md"` succeeds (never in an unattended run), and `gh auth status` succeeds. `PR: yes` is Step-1 intent, not authorization for the act: before `git push` or `gh pr create` — on this repo or any other — show the branch, target repo and staged file list, and get the user's explicit confirmation for that action. No confirmation → leave the branch and commit in place, report it, and give the user the commands to finish.

1. Create the branch: `git switch -c rule/<id>-<short-name-with-dashes>`.
2. Stage **only the files this run created or changed**, by explicit path — never `git add -A` or `git add .` (the tree may hold unrelated edits, e.g. a regenerated `src/dpi/mmt_dpi.h`):

   ```bash
   git add rules/<id>.<short_name>.xml check/expect/<names registered>.csv \
           [check/pcap/<id>.<short_name>.pcap] [docs/dpi-requests/<id>.<short_name>.md] \
           [check/lab/<id>.<short_name>/{mission.md,expect.json,<lab files>,out/*.provenance.json,out/verify.json}]   # never out/*.pcap or out/*.log
   git status --short     # every staged path (column 1) is in the list above
   ```

3. Commit: `git commit -m "feat(rules): add rule <id> <short description>"` with a body naming the source (CVE/ATT&CK/URL) and the test result line.
4. Push: `git push -u origin rule/<id>-<short-name-with-dashes>`.
5. Open the PR with the final report as body: `gh pr create --base main --title "feat(rules): rule <id> — <attack name>" --body-file "$WORK/report.md"`.
6. Record the PR URL in the report.

If push or `gh pr create` fails, leave the branch and commit in place, report the exact error, and give the user the command to retry. Never force-push, never push to `main`.
