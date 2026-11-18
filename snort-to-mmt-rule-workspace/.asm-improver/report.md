# Skill standard — closing check (Path A)

**Skill:** `snort-to-mmt-rule` · **Version:** 1.0.0 · **Verdict: PASS** (Gate 1 + Gate 2 on the final state; the independent review findings and their dispositions are below)

## Creation

Scaffolded with skill-creator's initializer, from the repo root:

```
python3 <skill-creator>/scripts/init_skill.py snort-to-mmt-rule --path .
```

The example files it created (`references/api_reference.md`, `scripts/example.py`, `assets/example_asset.txt`) were deleted. `SKILL.md`, `docs/README.md` and `references/verification.md` were adapted from `suricata-to-mmt-rule` (PR #13), which mirrors `mmt-rule-generator` (Steps 0–9, Dependency Preflight, Repo Sync, Step Completion Reports, Self-Improve). `scripts/snort_parse.py` takes the lexing, port/range expressions and XML drafting (with the untrusted-text escaping from the PR #13 review) from `suricata_parse.py` and replaces the front-end with Snort 3 rules: service rules, inline content modifiers, `http_header:field`, Snort 3 buffer names, Snort 2 detection. `scripts/verify_conversion.sh` keeps the provenance gate, TODO check, hardened MMT run and equivalence, and replaces the Suricata replay with `snort-rule-generator`'s `snort.sh` (lint, replay, count). `scripts/to_snort3.sh` is new (snort2lua in the pinned Snort image). The MMT-side tools come from `$MRG` and Snort from `$SRG`, not copied.

## Gate 2 — asm eval

`asm eval snort-to-mmt-rule --json` on the final state: **overallScore 99 (A)**, min category 9.

| Category | Score |
|---|---|
| structure | 10 |
| description | 10 (37 words) |
| prompt-engineering | 10 |
| context-efficiency | 9 (body 1498 words) |
| safety | 10 |
| testability | 10 |
| license | 10 |
| naming | 10 |
| pii | 10 |
| script-lint | 10 (shellcheck: 0 findings on the 3 shell scripts) |

Raised during the loop: description 8 → 10 (41 → 37 words), context-efficiency 7 → 9 (body 1575 → 1498 words: the two dependency paragraphs merged, Step 1/6 failure lines shortened, the Step 6 check list moved to `references/verification.md` → *Checks*).

## Gate 1

| # | Check | Status | Evidence |
|---|---|---|---|
| 1 | quick_validate, no WARNING | pass | `quick_validate.py snort-to-mmt-rule` → exit 0, only output `Skill is valid!` |
| 2 | Frontmatter audit | pass | keys name/description/license/effort/dependencies/metadata; name = dir; quoted values |
| 3 | Body < 500 lines, < 3000 words | pass | 165 lines, 1498 words (asm count) |
| 4 | Description ≤ 250, negative clause | pass | 230 chars; "Not for writing Snort, Suricata or MMT rules from a CVE" |
| 5 | metadata.version + author | pass | 1.0.0, Luong NGUYEN |
| 6 | docs/README.md AI-skip notice + template sections | pass | first lines; Highlights, When to Use, How It Works, Usage, Resources, Dependencies, Output |
| 7 | Script errors descriptive | pass | run in this check: each of the 3 shell scripts with `--bogus` → exit 1, `--help` → exit 0; `verify_conversion.sh` with no args and with missing pcaps, `to_snort3.sh` with no args and a missing input, `snort_parse.py` with no args, `--bogus` and `--file /nonexistent`: each prints `Error: <what>. <fix>` on stderr and exits 1. A value-taking flag given last exits 1 (selftest `verify-novalue`, `to3-novalue`) |
| 8 | references/ paths exist | pass | `references/snort-mapping.md`, `references/verification.md`, 4 scripts; every `$MRG/...` and `$SRG/...` path resolves in the sibling skills |
| 9 | Step reports + Repo Sync | pass | `## Workflow` → `$MRG/references/step-reports.md` (Step 3 checks named); `## Repo Sync Before Edits (mandatory)` |
| 10 | Dependency preflight | pass | `dependencies:` cyberlab, mmt-rule-generator, snort-rule-generator; `asm deps discover ./snort-to-mmt-rule --json` lists all three; discovery in Step 0, cyberlab acquired at first use (Step 4) with a session, `$CL` from `skillMdPath`, release after Step 8 and on every stop. The e2e run acquired cyberlab (`asm deps acquire … --session snort-to-mmt-rule-e2e-42886`) and released it with no errors |
| 11 | Human-review checks | pass (4 = n/a) | 1 one action per step with a "Done when"/RESULT line; 2 output contract in Step 8 and `references/verification.md` → *Report* (status line, original rule, mapping table, checks, MMT vs Snort counts, limits, decision); 3 Markdown report + short chat version; 4 interactive report n/a (one rule per run); 5 understanding criteria in `## Acceptance Criteria` and the non-negative evals |
| 12 | Self-Improve | pass | template section after Step 9 with three tailored signal bullets (naming/description/mapping layout; MMT/Snort image, variables, `$MRG`/`$SRG`; dropped GAPs, `$HOME_NET`, PR) |

## Harness evidence (separate from the gates)

- `scripts/selftest.sh` (host only, no Docker) → `RESULT PASS (87 cases)`: Snort 3 parser fixtures (inline modifiers, sticky buffers, `http_header:field`, service rules, ports, `|hex|`, escapes, `pcre`/`detection_filter` → APPROX, Snort 2 → exit 2, the Snort 2/3 ambiguity → assumption, `http_param` with a value, GAP buffers, `bufferlen`, ICMP payload), hostile rule text (C/XML/description escaping), usage errors of all scripts, the provenance gate (sidecar, sha256, origin, `verify.json`), the equivalence decision (`--decide`) and the TODO check.
- E2E (`experiments/2026-11-18-snort-to-mmt-httpbrowser-ua/`): Snort community sid 1:42886 → rule 230, `verify_conversion.sh … --min-alerts 4 --valgrind` → `RESULT PASS`, MMT 4 / Snort 4 on the attack trace, 0 / 0 on the benign one; two sensitivity mutants (`nocase` off; content on the whole payload) → `RESULT FAIL` each.
- Whole Snort 3 community ruleset (4040 rules): no parser crash; 3854 drafts well-formed XML; 60 seeded drafts compiled with `-Werror` in the MMT container, 60/60 `RESULT PASS` after the ICMP fix (`compile-sample/results.txt`).
- `to_snort3.sh` on a Snort 2 rule (`content:"/evil.php"; nocase; http_uri;`) → `PASS to_snort3 1 rule(s) converted`; the output parses as `http_uri; content:"/evil.php",nocase;`.

## Not done

- With-skill and baseline eval runs of `evals/evals.json` (8 prompts) were **not** run; triggering accuracy and end-to-end behaviour of a fresh agent are unmeasured.
- `pcre`, relative content modifiers, `detection_filter`, `flowbits` and byte operations are graded APPROX by the parser and were not exercised end to end.
- Human review of outputs: none recorded.
