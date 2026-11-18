# Skill standard — closing check (Path A)

**Skill:** `snort-rule-generator` · **Version:** 1.0.0 · **Verdict: PASS** (Gate 1 + Gate 2 on the final state; adversarial review pending)

## Creation

Scaffolded with skill-creator's initializer, from the repo root:

```
python3 ~/.mcc/profiles/csdaisy/skills/skill-creator/scripts/init_skill.py snort-rule-generator --path .
```

The example files it created (`references/api_reference.md`, `scripts/example.py`, `assets/example_asset.txt`) were deleted; `SKILL.md` and `docs/README.md` were rewritten from the template, mirroring `mmt-rule-generator` (Steps 0–9, Dependency Preflight on cyberlab, Repo Sync, Step Completion Reports, Self-Improve).

## Gate 2 — asm eval

`asm eval snort-rule-generator --json` (2026-11-18): **overallScore 98 (A)**, min category 9.

| Category | Score |
|---|---|
| structure | 10 |
| description | 10 |
| prompt-engineering | 10 |
| context-efficiency | 9 (body 1491 words) |
| safety | 9 |
| testability | 10 |
| license | 10 |
| naming | 10 |
| pii | 10 |
| script-lint | 10 (shellcheck: no error or warning) |

Raised during the loop: context-efficiency 7 → 9 (body 1677 → 1491 words), script-lint 2 → 10 (braces around sid expansions in regexes, temp-dir array, split `local` assignments).

## Gate 1

| # | Check | Status | Evidence |
|---|---|---|---|
| 1 | quick_validate, no WARNING | pass | `quick_validate.py snort-rule-generator` → exit 0, `Skill is valid!`, empty stderr |
| 2 | Frontmatter audit | pass | keys name/description/license/effort/dependencies/metadata; name = dir; quoted values; README tagline = description |
| 3 | Body < 500 lines, < 3000 words | pass | 165 lines, 1491 words (asm count) |
| 4 | Description ≤ 250, negative clause | pass | 246 chars, "Not for mmt-security, Suricata or Sigma rules, or incident response" |
| 5 | metadata.version + author | pass | 1.0.0, Luong NGUYEN |
| 6 | docs/README.md AI-skip notice + template sections | pass | first lines; Highlights, When to Use, How It Works, Usage, Resources, Dependencies, Output |
| 7 | Script errors descriptive | pass | each of the 6 scripts run with no args, a bogus option and a missing path (`fetch_intel.py`: no args, a bogus id): `Error: <what>, <input>, <fix>` on stderr (usage text for `fetch_intel.py` with no args), exit 1 |
| 8 | references/ paths exist | pass | all 7 references, `assets/snort.Dockerfile` and 6 scripts resolve |
| 9 | Step reports + Repo Sync | pass | `## Workflow` → `references/step-reports.md`; `## Repo Sync Before Edits (mandatory)` |
| 10 | Dependency preflight | pass | `dependencies: [github:montimage-projects/cyberlab:skills/cyberlab]`; `asm deps discover ./snort-rule-generator --json` lists it; the four elements of `dependency-preflight.md` are in `## Dependency Preflight`: discovery in Step 0, acquire at first use (Step 4) with a caller session, direct use of `skillMdPath` via `$CL`, release in `finally` after Step 8 and on every stop. The acquire/release path itself was not executed |
| 11 | Human-review checks (`human-review-audit.md`) | pass (4 = n/a) | 1 controlled instructions: one action per Step 0 item, each step ends with a command/file "Done when" or RESULT line; 2 output contract: Step 8 + `references/final-report.md` require Result/Evidence/Uncertainty/Decision; 3 format: Markdown report + short chat version; 4 interactive report n/a (one rule per run, nothing to filter); 5 understanding criteria in `## Acceptance Criteria` (+ "understanding is unconfirmed" without human answers) and in every non-negative eval |
| 12 | Self-Improve | pass | `self-improve.md` template after Step 9; a diff against it differs only in the three tailored signal bullets (msg/classtype, image/rules repo, threshold policy) |

## Harness evidence (separate from the gates)

On the cyberlab FTP brute-force lab (ProFTPD; `attack.pcap` 110 frames / 8 `530` replies, `benign.pcap` 24 frames / one `230`):

- `scripts/selftest.sh --lab <lab>` → 17 cases, `RESULT PASS` (good rule and flowbits pair pass; broken keyword, orphan checker, empty file, benign-firing, never-matching, other-sid, no provenance, sha256 mismatch, bad-magic, truncated and header-only pcaps fail for their stated reason; crafted, no-lab PARTIAL, usage and hardening behave as documented). Run with Homebrew bash 5.3 and again with `/bin` first in `PATH` (macOS bash 3.2.57 for every script). The lab files were unchanged afterwards (sha256 of every file compared).
- `scripts/test_rule.sh` on the detection_filter rule → `PASS attack attack.pcap: 3 alert(s) for sid 1000001`, `PASS benign benign.pcap: 0 alerts for sid 1000001`, `RESULT PASS`.
- `register_test.sh` / `regression.sh` in a scratch rules repo: register PASS, regression OK; a second rule firing on the test → regression `FAIL ... (differs: 1:1000002)` and re-register `FAIL pre-existing`; a missing test pcap → regression FAIL.
- Sensitivity: 11 hand mutations of the scripts (substring sid match, a dropped hardening flag, a writable input mount, no DAQ-error check, no analyzed check, no flowbits grep, no lint exit check, no sha256 check, no sidecar check, benign/attack checks forced to pass) each turned the matching selftest case red; every mutation was reverted.

## Not done

- With-skill and baseline eval runs of `evals/evals.json` were **not** run; triggering accuracy and end-to-end behaviour on the 7 prompts are unmeasured.
- Adversarial review: pending (run by the orchestrator in QA).
- Human review of outputs: none recorded.
