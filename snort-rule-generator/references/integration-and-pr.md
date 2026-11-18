# Integration, regression and pull request

Read parts 1–2 in Step 7 and part 3 in Step 9. Integration starts only after Step 6 ended with `RESULT PASS` from `scripts/test_rule.sh` (a `RESULT PARTIAL` no-lab run skips Step 7: say so in the report). Parts 1 and 2 always run; part 3 (PR) runs only when authorized.

## How the `tests/` suite compares

Each registered test is `tests/<sid>.<short_name>/` in the rules repo: the cyberlab traces (`attack.pcap`, `benign.pcap`, more variants), their `*.provenance.json`, and `expect.json`:

```json
{ "attack.pcap": { "1:1000001": 3 }, "benign.pcap": {} }
```

`scripts/regression.sh` replays every pcap of every test with **all** `rules/*.rules` loaded (one container per pcap, `snort.sh replay`) and compares the alert count of every `gid:sid` with `expect.json`. Consequences:

- An expect file holds the counts of every rule for that pcap. Never hand-edit it; `register_test.sh` writes it.
- A new rule that fires on **any** existing test pcap makes that test fail until its hits are registered or the rule is fixed.
- The replays raise Snort's event queue to 64 events per packet, so co-loaded rules do not hide each other's alerts.

## 1. Register the rule's traces

```bash
$S/register_test.sh --sid <sid> --name <sid>.<short_name> --lab labs/<sid>.<short_name>
```

It copies the traces that carry a valid cyberlab sidecar into `tests/<sid>.<short_name>/`, replays them with all rules, requires ≥1 alert for the sid on `attack.pcap` and 0 on `benign.pcap`, and writes `expect.json`. If an `expect.json` already exists and another sid's counts changed, it prints `FAIL pre-existing` and stops instead of hiding that failure: list it in the report.

Done when it prints `PASS tests/<sid>.<short_name>/expect.json: ...`.

## 2. Regression against the baseline, and classify new failures

```bash
$S/regression.sh --out "$WORK/regression-after.txt"
comm -13 <(cut -d' ' -f1 "$WORK/regression-baseline.txt" | sort) <(cut -d' ' -f1 "$WORK/regression-after.txt" | sort)
```

Each line of the `--out` file is `<test> <gid:sid ...>` (the sids whose counts differ). For every **new** failing test:

1. If the sids are exactly `1:<sid>` (only the new rule differs), look at its alerts on that test's pcaps: `$S/snort.sh replay --rules rules/ --pcap tests/<test>/<pcap> --out "$WORK/check-<test>"` then `$S/snort.sh count --alerts "$WORK/check-<test>/alert_json.txt"`.
2. A true detection of the attack class (that test's attack trace shows the same behaviour): list it in the report as "also detects in <test>" and put the refresh of that test's `expect.json` under Decision. This run never rewrites another rule's test.
3. A false positive (a benign pcap, or an unrelated attack): fix the rule (Step 6 loop) and re-run Step 7 from part 1.
4. If other sids appear, the change broke something else: stop and report it.

Done when `comm` prints nothing, or every remaining name is explained in the report. Failures present in the baseline are pre-existing: list them, do not fix them in this PR.

## 3. Branch, commit, pull request

Only when parts 1–2 are done, every check passed, `grep -qx 'PR: yes' "$WORK/brief.md"` succeeds (never in an unattended run), and `gh auth status` succeeds.

1. Create the branch: `git switch -c rule/<sid>-<short-name-with-dashes>`.
2. Stage **only the files this run created or changed**, by explicit path — never `git add -A` or `git add .`:

   ```bash
   git add rules/<sid>.<short_name>.rules tests/<sid>.<short_name>/ \
           labs/<sid>.<short_name>/{mission.md,expect.json,<lab files>,out/*.provenance.json,out/verify.json}   # never labs/*/out/*.pcap or out/*.log
   git status --short     # every staged path (column 1) is in the list above
   ```

3. Commit: `git commit -m "feat(rules): add snort rule <sid> <short description>"` with a body naming the source (CVE/ATT&CK/URL), the image line and the `RESULT PASS` line.
4. Push: `git push -u origin rule/<sid>-<short-name-with-dashes>`.
5. Open the PR with the final report as body: `gh pr create --base main --title "feat(rules): snort rule <sid> — <attack name>" --body-file "$WORK/report.md"`.
6. Record the PR URL in the report.

If push or `gh pr create` fails, leave the branch and commit in place, report the exact error, and give the user the command to retry. Never force-push, never push to `main`.
