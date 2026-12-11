# Integration, regression and pull request

Read part 0 in Step 0, parts 1–2 in Step 7 and part 3 in Step 9. Integration starts only after Step 6 ended with `RESULT PASS` from `scripts/test_rule.sh` (a `RESULT PARTIAL` no-lab run skips Step 7: say so in the report). Parts 1 and 2 always run; part 3 (PR) runs only when authorized. Every command below starts with `. <absolute $WORK>/paths.env` (shell state does not persist between tool calls) and uses `$R`, the rules repo.

## 0. Repo sync and layout (Step 0)

Work only in `$R` (pinned in Step 0) and `$WORK`; never search the filesystem for another rules repo. Run SKILL.md's Repo Sync snippet. Each guard that fails skips the sync; it is not an error. Note the skip in the brief and in the report's Uncertainty:

| State | Guard that fails | Action and note |
|---|---|---|
| Detached HEAD | `git symbolic-ref -q HEAD` | skip; `ASSUMED: detached HEAD, not synced` |
| Unborn HEAD (no commit yet) | `git rev-parse -q --verify HEAD` | skip; `ASSUMED: unborn branch, not synced` |
| No `origin` remote | `git remote get-url origin` | skip; `ASSUMED: local-only repo` |
| Branch has no upstream | `git rev-parse -q --verify '@{u}'` | skip; `ASSUMED: local-only repo` |
| Tracked files modified (`git status --porcelain --untracked-files=no` prints lines) | — | `git stash push` (no `-u`), sync, `git stash pop` |
| `git pull --rebase` stops on a conflict | — | `git rebase --abort`; stop the run and ask the user (unattended: BLOCKED). The only sync state that stops the run |
| `git fetch` fails (network) | — | skip; note `ASSUMED: not synced (fetch failed: <error>)` |

**Creating the layout** (only with the user's permission, never unattended): in the repo root the user named,

```bash
touch .suricata-rule-generator; mkdir -p rules tests labs
printf '%s\n' 'labs/*/out/*.pcap' 'labs/*/out/*.log' >> .gitignore
```

The `.gitignore` lines keep raw lab captures and logs out of commits (`register_test.sh` copies the traces into `tests/`).

## How the `tests/` suite compares

Each registered test is `tests/<sid>.<short_name>/` in the rules repo: the cyberlab traces (`attack.pcap`, `benign.pcap`, more variants), their `*.provenance.json`, and `expect.json`:

```json
{ "attack.pcap": { "1:1000001": 3 }, "benign.pcap": {} }
```

`scripts/regression.sh` replays every pcap of every test with **all** `rules/*.rules` loaded (one container per pcap, `suricata.sh replay`) and compares the alert count of every `gid:sid` with `expect.json`. An `expect.json` that is empty, not JSON (e.g. merge markers) or not `{"<pcap>": {"<gid>:<sid>": count}}` fails closed as `unreadable:expect.json`; a listed pcap that is gone is `missing:<pcap>`; a Suricata error is `runtime:<pcap>`. Consequences:

- An expect file holds the counts of every rule for that pcap. Never hand-edit it; `register_test.sh` writes it.
- A new rule that fires on **any** existing test pcap makes that test fail until its hits are registered or the rule is fixed.
- The replays raise Suricata's `packet-alert-max` from 15 to 64 alerts per packet, so co-loaded rules do not hide each other's alerts; counts are by `gid:sid` from `eve.json`.

## 1. Register the rule's traces

```bash
$S/register_test.sh --repo "$R" --sid <sid> --name <sid>.<short_name> --lab "$R/labs/<sid>.<short_name>"
```

It copies the traces that carry a valid cyberlab sidecar and passed cyberlab's verify (`out/verify.json` entry with the pcap's sha256, every check ok) into `tests/<sid>.<short_name>/`, recording `"cyberlab_verify": "pass"` in each copied sidecar, replays them with all rules, requires ≥1 alert for the sid on each attack trace and 0 on each benign trace, records the other copied traces in `expect.json` without a check, and writes `expect.json` atomically (temp file + rename). If an `expect.json` already exists and another sid's counts changed, or it is unreadable, it prints `FAIL pre-existing` and stops instead of hiding that failure: list it in the report. A trace that failed or lacks verify prints `FAIL cyberlab verify <trace>: ...` and stops (exit 2) before anything is copied: fix the lab and re-run the mission.

**Trace roles.** The attack and benign traces are `attack.pcap` and `benign.pcap` unless you name them with `--attack <trace>` and `--benign <trace>` (repeatable, the bare file name in `<lab>/out`; any role flag replaces both defaults, and without `--variant` at least one of each is needed). Pass the roles you gave `test_rule.sh`, e.g. for a lab whose traces are `attack-http.pcap`, `attack-http-legacy.pcap` and `benign.pcap`:

```bash
$S/register_test.sh --repo "$R" --sid <sid> --name <sid>.<short_name> --lab "$R/labs/<sid>.<short_name>" \
  --attack attack-http.pcap --attack attack-http-legacy.pcap --benign benign.pcap
```

A named trace that is not among the verified traces stops it (exit 1) before anything is copied. The PASS line lists every checked trace with its count: `... sid <sid> <n> alert(s) on attack-http.pcap, <n> alert(s) on attack-http-legacy.pcap, 0 on benign.pcap; <k> pcap(s) registered`.

**Variants on another server** (`labs/<sid>.<short_name>-<tag>/`, see `lab-traffic.md`): register each after the main lab with `--variant <tag>`:

```bash
$S/register_test.sh --repo "$R" --sid <sid> --name <sid>.<short_name> --lab "$R/labs/<sid>.<short_name>-<tag>" --variant <tag>
```

Its traces land in the same `tests/<sid>.<short_name>/` as `<tag>-attack.pcap` and `<tag>-benign.pcap` (so the main `attack.pcap` is never overwritten), and it checks the sid on those two, or on `<tag>-<trace>` for each `--attack`/`--benign` (given without the prefix). With `--variant`, one role is enough: `--benign <trace>` alone registers another lab's benign trace, such as the default benign set (`lab-traffic.md`). Each sidecar is copied as `<tag>-<trace>.provenance.json` with `trace` rewritten to the new file name and the cyberlab name kept in `original_trace`; the bytes, `sha256` and `origin` are unchanged, so `test_rule.sh` still verifies the copy (`trace` = file name, `sha256` = file's). Rewriting only the file name was chosen over a name map in `expect.json`, because `regression.sh` reads every `expect.json` key as a pcap. Cite both names in the report.

Done when it prints `PASS tests/<sid>.<short_name>/expect.json: ...`.

## 2. Regression against the baseline, and classify new failures

```bash
$S/regression.sh --repo "$R" --out "$WORK/regression-after.txt"
awk 'FILENAME == ARGV[1] { for (i = 2; i <= NF; i++) old[$1 SUBSEP $i] = 1; next }
     { n = ""; for (i = 2; i <= NF; i++) if (!(($1 SUBSEP $i) in old)) n = n " " $i; if (n != "") print $1 n }' \
  "$WORK/regression-baseline.txt" "$WORK/regression-after.txt"
```

Each line of the `--out` file is `<test> <gid:sid ...>` (the sids whose counts differ, plus any `unreadable:expect.json`, `missing:<pcap>` or `runtime:<pcap>` token). The `awk` compares whole lines, token by token: it prints `<test> <new tokens...>` for every test whose after-line carries a token its baseline line does not (a test absent from the baseline prints all its tokens). A test that was already failing in the baseline still prints when it gains a token, e.g. `1:<sid>` from a false positive on its `benign.pcap`. For every printed line:

1. If the new tokens are exactly `1:<sid>` (only the new rule differs), even on a test already failing in the baseline, look at its alerts on that test's pcaps: `$S/suricata.sh replay --rules "$R/rules" --pcap "$R/tests/<test>/<pcap>" --out "$WORK/check-<test>"` then `$S/suricata.sh count --alerts "$WORK/check-<test>/eve.json"`.
2. A true detection of the attack class (that test's attack trace shows the same behaviour): list it in the report as "also detects in <test>" and put the refresh of that test's `expect.json` under Decision. This run never rewrites another rule's test.
3. A false positive (a benign pcap, or an unrelated attack): fix the rule (Step 6 loop) and re-run Step 7 from part 1.
4. If any other new token appears (another sid, or `unreadable:`/`missing:`/`runtime:`), something else broke: stop and report it.

Done when the `awk` prints nothing, or every new token it prints is explained in the report, and `git -C "$R" status --short` lists only this run's `rules/`, `tests/` and `labs/` files. A baseline token still present, unchanged, on the same test is pre-existing: list it, do not fix it in this PR. A new token on a test that was already failing is not pre-existing.

## 3. Branch, commit, pull request

Only when parts 1–2 are done, every check passed, `grep -qx 'PR: yes' "$WORK/brief.md"` succeeds (never in an unattended run), and `gh auth status` succeeds.

1. Create the branch: `cd "$R" && git switch -c rule/<sid>-<short-name-with-dashes>`.
2. Stage **only the files this run created or changed**, by explicit path — never `git add -A` or `git add .`:

   ```bash
   git add rules/<sid>.<short_name>.rules tests/<sid>.<short_name>/ \
           labs/<sid>.<short_name>/{mission.md,expect.json,<lab files>,out/*.provenance.json,out/verify.json}   # never labs/*/out/*.pcap or out/*.log
   git status --short     # every staged path (column 1) is in the list above
   ```

3. Commit: `git commit -m "feat(rules): add suricata rule <sid> <short description>"` with a body naming the source (CVE/ATT&CK/URL), the image line and the `RESULT PASS` line.
4. Push: `git push -u origin rule/<sid>-<short-name-with-dashes>`.
5. Open the PR with the final report as body: `gh pr create --base main --title "feat(rules): suricata rule <sid> — <attack name>" --body-file "$WORK/report.md"`.
6. Record the PR URL in the report.

If push or `gh pr create` fails, leave the branch and commit in place, report the exact error, and give the user the command to retry. Never force-push, never push to `main`.
