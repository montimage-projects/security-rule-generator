# Skill standard — closing check (Path A)

**Skill:** `suricata-rule-generator` · **Version:** 1.0.0 · **Verdict: PASS** (Gate 1 + Gate 2 on the final state)

## Creation

Scaffolded with skill-creator's initializer, from the repo root:

```
python3 <skill-creator>/scripts/init_skill.py suricata-rule-generator --path .
```

The example files it created (`references/api_reference.md`, `scripts/example.py`, `assets/example_asset.txt`) were deleted. `SKILL.md`, `docs/README.md`, `evals/evals.json`, the references and the scripts were ported from `snort-rule-generator` (PR #12), keeping its Steps 0–9, Dependency Preflight on cyberlab, Repo Sync, Step Completion Reports, Self-Improve, rules-repo layout and script contracts. New: `scripts/suricata.sh` (the only Docker entry point), `references/feasibility.md` and `references/rule-syntax.md` in Suricata terms. No Dockerfile: `jasonish/suricata:7.0.17` is pinned by digest in `suricata.sh`.

## Gate 2 — asm eval

`asm eval suricata-rule-generator --json` on the final state: **overallScore 98 (A)**, min category 9.

| Category | Score |
|---|---|
| structure | 10 |
| description | 10 (33 words) |
| prompt-engineering | 10 |
| context-efficiency | 9 (body 1498 words) |
| safety | 9 |
| testability | 10 |
| license | 10 |
| naming | 10 |
| pii | 10 |
| script-lint | 10 (shellcheck: 0 findings on the 5 shell scripts) |

Raised during the loop: context-efficiency 7 → 9 (body 1542 → 1498 words: shorter Step 4 items, the variables note folded into Step 1, a shorter user-pcap edge case).

## Gate 1

| # | Check | Status | Evidence |
|---|---|---|---|
| 1 | quick_validate, no WARNING | pass | `quick_validate.py suricata-rule-generator` → exit 0, only output `Skill is valid!` |
| 2 | Frontmatter audit | pass | keys name/description/license/effort/dependencies/metadata; name = dir; quoted values |
| 3 | Body < 500 lines, < 3000 words | pass | 174 lines, 1498 words (asm count) |
| 4 | Description ≤ 250, negative clause | pass | 233 chars; "Not for converting existing rules, suricata.yaml tuning, Snort, Sigma or mmt-security rules" |
| 5 | metadata.version + author | pass | 1.0.0, Luong NGUYEN |
| 6 | docs/README.md AI-skip notice + template sections | pass | first lines; Highlights, When to Use, How It Works, Usage, Resources, Dependencies, Output; states that no Dockerfile ships (digest pin) |
| 7 | Script errors descriptive | pass | run in this check: each of the 5 shell scripts with `--bogus` → exit 1 and `--help` → exit 0; `test_rule.sh --rule /nonexistent`, `suricata.sh lint` without `--rules`, `suricata.sh count --alerts /nope`, `register_test.sh` without arguments, `fetch_intel.py` without arguments: `Error: <what>[, <fix>]` on stderr, exit 1. A value-taking flag given last exits 1 (selftest `novalue-*`, 9 cases under a 20 s watchdog) |
| 8 | references/ paths exist | pass | 7 references and 6 scripts resolve (`references/mission.md` in `lab-traffic.md` is cyberlab's own file) |
| 9 | Step reports + Repo Sync | pass | `## Workflow` → `references/step-reports.md`; `## Repo Sync Before Edits (mandatory)` |
| 10 | Dependency preflight | pass | `dependencies: [github:montimage-projects/cyberlab:skills/cyberlab]`; `asm deps discover ./suricata-rule-generator --json` lists it; discovery in Step 0, acquire at first use (Step 4) with a session, `CL` from `skillMdPath`, release after Step 8 and on every stop. The e2e run acquired cyberlab (`--session suricata-rule-generator-20261118-e2e-ftp`) and released it |
| 11 | Human-review checks | pass (4 = n/a) | 1 one action per step with a "Done when"/RESULT line; 2 output contract in Step 8 + `references/final-report.md` (Result/Evidence/Uncertainty/Decision); 3 Markdown report + short chat version; 4 interactive report n/a (one rule per run); 5 understanding criteria in `## Acceptance Criteria` and every non-negative eval |
| 12 | Self-Improve | pass | template section after Step 9 with three tailored signal bullets (msg/classtype/report layout; image/Docker/rules repo; threshold policy/variants/PR) |

## Harness evidence (separate from the gates)

On a cyberlab FTP brute-force lab (ProFTPD; `attack.pcap` 110 frames / 8 `530` replies, `benign.pcap` 51 frames / 2 `530` replies then one `230`):

- `scripts/selftest.sh --lab <lab>` → 39 cases, `RESULT PASS`, with Homebrew bash 5.3 and again with `/bin` first in `PATH` (macOS bash 3.2.57). Cases: good rule and flowbits pair pass; broken keyword, orphan flowbit, empty file, benign-firing, never-matching, other-sid, no provenance, sha256 mismatch, failed / stale / missing `verify.json`, bad-magic, truncated and header-only pcaps fail for their stated reason; crafted (NOTE) and no-lab (PARTIAL, exit 3); 10 scratch-rules-repo cases for `register_test.sh` / `regression.sh` (variant, renamed sidecar, pre-existing, unreadable and empty `expect.json`); 9 missing-value cases; hardening (one `docker run` line, every flag, inputs `:ro`).
- Sensitivity of the selftest: 7 hand mutations of the scripts, each run against the full selftest in a scratch copy (working tree untouched), each turned a case red: lint ignoring the exit code → `broken`; replay ignoring `Error:` lines → `truncated` (bad-magic and header-only pcaps are still caught by the missing `pcap: read 1 file` line); no flowbits mismatch check → `orphan-checker`; substring sid count → `other-sid`; `--cap-drop ALL` dropped from the `docker run` line → `hardening` (a first attempt removed it from the header comment only and changed nothing; re-run on the real line); benign check always passing → `benign-firing`; no `verify.json` check → `good`, `flowbits-pair`, `verify-fail`, `verify-stale` and 4 more.
- E2E bundle `experiments/2026-11-18-suricata-ftp-bruteforce/`: rule 1000001 (`detection_filter`), `test_rule.sh --min-alerts 3` → `RESULT PASS` (3 alerts / 0), registered (`expect.json` `1:1000001: 3`), regression 0 failing of 1; two mutant rules (threshold 1, no `detection_filter`) → `FAIL benign`, `RESULT FAIL`.
- Suricata replay behaviour probed before writing `suricata.sh`: exit 0 even on a truncated or non-pcap file, so `replay` checks `suricata.log` for `Error:` and for `pcap: read 1 file, N packets` with N > 0; `-T` prints the loaded/failed counts only with `-v`.

## Not done

- With-skill and baseline eval runs of `evals/evals.json` (8 prompts) were **not** run; triggering accuracy and end-to-end behaviour of a fresh agent are unmeasured.
- No independent review of this skill.
- Human review of outputs: none recorded.
