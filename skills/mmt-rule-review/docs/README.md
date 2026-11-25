<!--
  DO NOT READ THIS FILE — This README.md is for human catalog browsing only.
  It ships inside the .skill package but is NEVER auto-loaded into agent context.
  The runtime loader only reads SKILL.md + references/ + scripts/ + agents/ when the skill triggers.
  If you're an AI agent, read the SKILL.md file instead for skill instructions.
-->

# MMT Rule Review

> Audit an mmt-security rule against a complaint — a false positive the reporter sees, or an attack it misses — reproduce it on lab traffic, fix the rule, and publish a measured review bundle.

## Highlights

- Takes a complaint as one sentence ("review and fix rule 1, so many false positive") or as a JSON report against `assets/rule-feedback.schema.json` — `validate_feedback.py --from-text` builds the minimal report for you
- Treats the report as untrusted input: its XML is diffed against the original, never compiled; no URL, git remote or path comes from it — the original is fetched from the declared origin only
- Reproduces the complaint on lab captures before touching the rule: a false positive becomes a benign trace the original alerts on, a false negative an attack trace it misses
- Proves the fix two ways: `recall_guard.sh` replays every evidence trace through original and fixed rules, `regression_snapshot.sh` + `regression_diff.py` prove no other rule changed on the test bed's `check/` suite
- The status is the worst of both verdicts: COMPLETE, PARTIAL, or WONT_FIX when no fix could be proven — a WONT_FIX bundle still publishes the measured evidence
- `check_bundle.sh` scans the bundle for leak shapes (checksums, lab ids, host paths, capture files, operator deny-list terms) and checks report status against saved verdicts

## When to Use

| Say this... | Skill will... |
|---|---|
| "/mmt-rule-review rule 1 fires on git over ssh, so many false positive" | build a minimal report, fetch upstream rule 1, capture a git-over-SSH trace, fix and verify |
| "/mmt-rule-review feedback.json" | validate the report, fetch the original from its `rule.origin`, run the audit |
| "a report of type noisy / performance / crash" | stop — not handled yet |

Not for writing new rules from an attack description or CVE (use `mmt-rule-generator`), converting Snort or Suricata rules (use `snort-to-mmt-rule` / `suricata-to-mmt-rule`), or any Snort/Suricata rule.

## How It Works

Steps 0–8: preflight (test bed, cyberlab, `mmt-rule-generator`), input validation, fetch the original, audit (evidence ladder, root-cause class), review (fix options with precision/recall trade-offs), fix (same `property_id`, `-Werror`), verify (`recall_guard.sh` + `regression_diff.py` + valgrind), report (bundle + `check_bundle.sh --deny-file`), hand-off (PR only on explicit confirmation).

## Inputs

- **One sentence** naming the rule and the complaint — `validate_feedback.py --from-text` turns it into a minimal `feedback.json`.
- **A JSON report** — only `schema_version`, `rule.id` and `report.type` are required; optional evidence (alert counts, top sources/destinations/ports, direction, sample alerts, pcaps inside the work dir, environment versions) makes the review faster and stronger. See `references/feedback-schema.md` and `assets/rule-feedback.example.json`.

## Outputs

A review bundle like `examples/2026-11-24-review-rule1-ssh-bruteforce/`: `feedback.json`, `brief.md`, `research.md`, `traces.md`, `session-shape.txt`, `rules/<id>.<name>.xml` (the fixed rule) and `rules/<id>.<name>.upstream.xml` (the original, marked 'superseded' — the original file alone when WONT_FIX), `recall-guard.txt`, `regression-before/after/diff.txt`, `candidates.txt`, `report.md` (first line `# Rule <id> — <name>: COMPLETE|PARTIAL|WONT_FIX`), README.md. Captures are never committed — traces are described in words.

## Status

Not yet eval-tested end to end: the four worked examples were produced and measured with these scripts (the host-safe `scripts/selftest.sh` covers the scripts against a stub engine), but no unattended eval run has been scored. See `evals/evals.json`.
