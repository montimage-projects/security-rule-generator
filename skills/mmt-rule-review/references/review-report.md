# Review report and bundle format (read at Step 7)

The bundle is what a reviewer — or the next run — can check without rerunning anything. Every number in `report.md` comes from a saved output file in the same bundle, never from memory.

## report.md

First line, checked by `check_bundle.sh`:

```
# Rule <id> — <rule name>: COMPLETE|PARTIAL|WONT_FIX
```

The status is the **worst** of the saved `recall-guard.txt` verdict and `regression-diff.txt` verdict (COMPLETE < PARTIAL; a FAIL or an unreproduced complaint resolves to WONT_FIX, below). A report may claim less than the verdicts earned — the conservative direction — never more.

Sections (see `examples/2026-11-24-review-rule1-ssh-bruteforce/report.md`):

- **What was reported** — the complaint in the reporter's words and which rung of the evidence ladder reproduced it (report evidence, shipped traces, lab captures, stock checks).
- **How the attack works and how the rule detects it** — the seven parts of `references/attack-signal.md` for the rule as shipped (attack, signal and why it is distinctive, rule logic, look-alikes, evasions, sources, references). Checked by `check_attack_signal.py`, which also requires the rule's `References:` comment line. For WONT_FIX this is the original, which gets the header comment and nothing else.
- **Threat-intel references** — one line from `research.md`'s `## References`: whether the original rule carried ATT&CK, CAPEC or CVE ids (`present: …`; a present CAPEC id is kept only when its page, fetched in this run with `fetch_intel.py CAPEC-<n>`, describes the attack, and an id dropped for not matching is named), which ids the review added (`missing — added: …`), or `missing — none found — searched: …`.
- **Root cause** — the class from `references/root-causes.md` and the trace evidence for it.
- **Fix options** — the `candidates.txt` table: each candidate, its class, its before/after counts on the reproduction traces, why it was rejected or kept.
- **Checks** — one row per gate with its tool and result: compile (`-Werror` on the fixed rule), recall guard, regression diff, valgrind.
- **Results per trace** — the guard's `TRACE` lines as a table, labels only (never paths).
- **Regression on the stock checks** — the diff verdict and every `EXPECT check/expect/<check>.csv` line: the expect-file updates an upstream PR would carry.
- **Limits and assumptions** — every PARTIAL code in plain words: known evasions (`KNOWN_EVASION`), accepted reductions (`ALERTS_REDUCED`/`EXPECT_NOT_MET`), what was not measured (`*_UNTESTED`).
- **Decision** — the recommended next step (adopt the fix / keep the original), or the questions an unattended run would have asked.

**Superseded original.** When a fix ships, the bundle keeps the original as `rules/<id>.<name>.upstream.xml` beside the fixed `rules/<id>.<name>.xml`, and a README.md or report.md line names the upstream file 'superseded' (the marker `check_bundle.sh` and the catalog build look for) — the fixed rule keeps the same `property_id` and file name and *replaces* the original in `rules/`; two rules with one id must never be loaded together. A WONT_FIX bundle carries no marker and no upstream file — just the unchanged original.

## Bundle layout

```
<bundle>/
  feedback.json            validated input (the report or the --from-text output)
  feedback-validation.txt  validator output ending RESULT VALID
  brief.md                 one-page summary
  report.md                the review report (first line as above)
  research.md              audit notes: reproduction, root cause, class
  traces.md                every trace described in words — kind, what it is, byte/session
                           counts, where it came from — never a file or a path
  session-shape.txt        the sessions the reproduction produces
  candidates.txt           fix options tried, with measured before/after counts
  rules/
    <id>.<name>.xml          the fixed rule (COMPLETED/PARTIAL runs)
    <id>.<name>.upstream.xml the original, marked superseded
  recall-guard.txt         the guard's full output — its own first line is "GUARD
                           recall_guard 2", optionally preceded by a command header —
                           including "PASS valgrind <n> run(s) clean" when valgrind ran
  regression-before.txt    regression_snapshot.sh output, --replace <id>=original.xml
                           (--add original.xml when the test bed does not define the id)
  regression-after.txt     same, --replace <id>=fixed.xml (or --add fixed.xml)
  regression-classes.txt   the --classes file given to regression_diff.py
  regression-diff.txt      full regression_diff.py output
  README.md                human-facing bundle readme
```

## WONT_FIX shape

No fix was proven — the complaint could not be reproduced (`FP_NOT_REPRODUCED`/`FN_NOT_REPRODUCED`), the root cause is `working as intended`, or every candidate weakened the rule. The bundle then publishes **exactly one `rules/*.xml`** (the original, unmarked), no superseded marker anywhere, and `candidates.txt` holds the before counts plus the measured after counts of every rejected candidate — the evidence that "no fix" is the right answer.

## Leak rules

Captures are never committed; `traces.md` describes them in words. `check_bundle.sh` scans for the shapes it knows (64-hex digests, lab-run ids, host and container-mount paths, capture extensions) and, with `--deny-file`, the operator's own terms — the private dataset's name, its path fragment, lab identifiers. Terms are never printed. The shape checks alone cannot prove private names are absent — the deny file is required for that half.
