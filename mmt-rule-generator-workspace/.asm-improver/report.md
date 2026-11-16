# Skill standard — closing check (Path A)

**Skill:** `skills/mmt-rule-generator` · **Version:** 1.0.0 → 1.3.1 · **Verdict: PASS**

## Gate 2 — asm eval

| | Baseline (v1.1.0 draft) | Final (v1.3.1) |
|---|---|---|
| overallScore | 68 (C) | 100 |
| min category | 0 (license) | 10 |

Raised: license 0→10 (Apache-2.0 + LICENSE file), safety 4→10 (Prerequisites, gated push/PR/issue), testability 5→10 (Acceptance Criteria, Edge Cases, expected output), context-efficiency 7→10 (body 2037→1499 words; step table moved to `references/step-reports.md`), description 7→10, prompt-engineering 7→10. Iterations: `iter-1.json` … `iter-21.json`.

## Gate 1

| # | Check | Status | Evidence |
|---|---|---|---|
| 1 | quick_validate, no WARNING | pass | `Skill is valid!` |
| 2 | Frontmatter audit | pass | keys name/description/license/effort/metadata; name = dir; quoted values; README tagline matches |
| 3 | Body < 500 lines, < 3000 words | pass | 155 lines, 1499 words |
| 4 | Description ≤250, negative clause | pass | ~245 chars, "Not for Snort/Suricata/Sigma rules, DPI dissector code, or incident response" |
| 5 | metadata.version + author | pass | 1.3.1, Luong NGUYEN |
| 6 | docs/README.md AI-skip notice | pass | first lines |
| 7 | Script errors descriptive | pass | every script tested with a bogus option and missing inputs |
| 8 | references/ paths exist | pass | all 7 references + asset + 7 scripts resolve |
| 9 | Step reports + Repo Sync | pass | `## Workflow` → `references/step-reports.md`; `## Repo Sync Before Edits (mandatory)` |
| 10 | Dependency preflight | n/a (pass) | invokes no other skill |
| 11 | Human-review checks | pass (4 = n/a) | output contract in Step 8 + `references/final-report.md`; format: Markdown report + chat summary; interactive report n/a (one rule, no filtering); understanding criteria in `## Acceptance Criteria` |
| 12 | Self-Improve | pass | tailored template after Step 9 |

## Advisory (predictability)

- Invocation: user-invoked (`/mmt-rule-generator`), body reads "the user ran…" — pass.
- Branches: GAP vs SUPPORTED, unattended vs attended, repo-pcap vs lab — selectors inline in Steps 4/6 and leading word `unattended` — pass.
- Completion bars: every step ends with a command/file-based "Done when" or script RESULT line — pass.
- Delegation: Step 2 names its slice (`research-and-evidence.md` + brief); other steps need the user mid-step or depend on the previous step's exact output — pass.

## Behavioural evidence (separate from the gates)

See `../iteration-3/benchmark.json` notes and `review.html`. Understanding by a human reviewer: **unconfirmed** (no feedback.json yet).
