# Skill standard — closing check (Path A)

**Skill:** `snort-rule-generator` · **Version:** 1.0.0 · **Verdict: PASS** (Gate 1 + Gate 2 on the final state, re-run after the adversarial review fixes A1–A17)

## Creation

Scaffolded with skill-creator's initializer, from the repo root:

```
python3 ~/.mcc/profiles/csdaisy/skills/skill-creator/scripts/init_skill.py snort-rule-generator --path .
```

The example files it created (`references/api_reference.md`, `scripts/example.py`, `assets/example_asset.txt`) were deleted; `SKILL.md` and `docs/README.md` were rewritten from the template, mirroring `mmt-rule-generator` (Steps 0–9, Dependency Preflight on cyberlab, Repo Sync, Step Completion Reports, Self-Improve).

## Gate 2 — asm eval

`asm eval snort-rule-generator --json` (2026-11-18, re-run after the A1–A17 fixes, from the repo root): **overallScore 98 (A)**, min category 9.

| Category | Score |
|---|---|
| structure | 10 |
| description | 10 |
| prompt-engineering | 10 |
| context-efficiency | 9 (body 1497 words) |
| safety | 9 |
| testability | 10 |
| license | 10 |
| naming | 10 |
| pii | 10 |
| script-lint | 10 (shellcheck: 0 errors, 0 warnings; one style-level SC2001 info in `snort.sh`, present before this change) |

Raised during the loop: context-efficiency 7 → 9 (body 1677 → 1491 words), script-lint 2 → 10 (braces around sid expansions in regexes, temp-dir array, split `local` assignments). The A1–A17 fixes first pushed the body to 1738 words (context-efficiency 7); the repo-sync state table, layout creation and variant registration moved to `references/integration-and-pr.md` part 0/1 and the body was tightened back to 1497 words (9).

## Gate 1

| # | Check | Status | Evidence |
|---|---|---|---|
| 1 | quick_validate, no WARNING | pass | `python3 ~/.mcc/profiles/csdaisy/skills/skill-creator/scripts/quick_validate.py snort-rule-generator 2>&1` (re-run after A1–A17) → exit 0, only output `Skill is valid!`, no WARNING |
| 2 | Frontmatter audit | pass | keys name/description/license/effort/dependencies/metadata; name = dir; quoted values; README tagline and "Not for" line match the new description |
| 3 | Body < 500 lines, < 3000 words | pass | 174 lines, 1497 words (asm count) |
| 4 | Description ≤ 250, negative clause | pass | 245 chars; keeps "Snort 3 rule", "CVE or ATT&CK id", "/snort-rule-generator"; "Not for fixing or converting existing rules, snort.lua tuning, Snort 2, Suricata, Sigma or mmt-security rules" (matches quick_validate's `not for` pattern) |
| 5 | metadata.version + author | pass | 1.0.0, Luong NGUYEN |
| 6 | docs/README.md AI-skip notice + template sections | pass | first lines; Highlights, When to Use, How It Works, Usage, Resources, Dependencies, Output |
| 7 | Script errors descriptive | pass | each of the 6 scripts run with no args, a bogus option and a missing path (`fetch_intel.py`: no args, a bogus id): `Error: <what>, <input>, <fix>` on stderr (usage text for `fetch_intel.py` with no args), exit 1. A value-taking flag given last exits 1 with `<flag> needs a value` (selftest `novalue-*`); `--help` exits 0 on every script, `fetch_intel.py --help` included, and `snort.sh <subcommand> --help` prints the usage |
| 8 | references/ paths exist | pass | all 7 references, `assets/snort.Dockerfile` and 6 scripts resolve |
| 9 | Step reports + Repo Sync | pass | `## Workflow` → `references/step-reports.md`; `## Repo Sync Before Edits (mandatory)` |
| 10 | Dependency preflight | pass | `dependencies: [github:montimage-projects/cyberlab:skills/cyberlab]`; `asm deps discover ./snort-rule-generator --json` lists it; the four elements of `dependency-preflight.md` are in `## Dependency Preflight`: discovery in Step 0, acquire at first use (Step 4) with a caller session, direct use of `skillMdPath` via `$CL`, release in `finally` after Step 8 and on every stop. The acquire/release path itself was not executed |
| 11 | Human-review checks (`human-review-audit.md`) | pass (4 = n/a) | 1 controlled instructions: one action per Step 0 item, each step ends with a command/file "Done when" or RESULT line; 2 output contract: Step 8 + `references/final-report.md` require Result/Evidence/Uncertainty/Decision; 3 format: Markdown report + short chat version; 4 interactive report n/a (one rule per run, nothing to filter); 5 understanding criteria in `## Acceptance Criteria` and in every non-negative eval |
| 12 | Self-Improve | pass | `self-improve.md` template after Step 9; a diff against it differs only in the three tailored signal bullets (msg/classtype, image/rules repo, threshold policy) |

## Adversarial review (skill-creator, QA cycle 1)

| # | Finding | Disposition |
|---|---|---|
| A1 | FTP example read as WORKAROUND | fixed: `feasibility.md` — `pkt_data`/`content` on cleartext traffic an inspector or `stream_tcp` shows in `probe` is SUPPORTED (FTP e2e probe figures cited); WORKAROUND only when a parsed buffer exists but cannot be used, or nothing sees the traffic; Step 4 verdict line matches |
| A2 | shell state lost between tool calls | fixed: Step 0 writes `$WORK/paths.env` (WORK, R, S; CL appended at acquire); each command sources it by literal path; scripts get `--repo "$R"` (all four accept it); Steps 4–7 use `$R/...` paths |
| A3 | Repo Sync unhandled states | fixed: guarded snippet in SKILL.md; state table in `integration-and-pr.md` part 0 (no origin / no upstream → `ASSUMED: local-only repo`, detached or unborn HEAD → skip and note, only a rebase conflict stops, BLOCKED unattended); layout creation adds `.gitignore` with `labs/*/out/*.pcap`, `labs/*/out/*.log` |
| A4 | unattended undefined | fixed: Overview defines it (subagent, `claude -p`, eval); every gate takes the recommended answer, logged in `questions.md`; WORKAROUND → accept (PARTIAL), also in `feasibility.md` |
| A5 | brief lines not exact | fixed: Step 1 gives the literal `SID:`, `Name: <sid>.<snake_case>`, `PR: yes|no` block |
| A6 | Step 2 done criterion | fixed: "fetch_intel.py output (id inputs only)" |
| A7 | mission per variant vs per server | fixed: one mission per server, generator variants as extra traces (SKILL.md Step 2, `lab-traffic.md`) |
| A8 | "anchor every content" | fixed: anchor with depth/offset/distance/within when the position is fixed, otherwise bind to a sticky buffer |
| A9 | asm check `&& \|\|` chain | fixed: `if command -v asm …; then asm deps discover … \|\| echo "discover failed"; else echo "asm missing"; fi`, run in Step 0 item 4; `step-reports.md` Step 0 row lists it |
| A10 | empty input | fixed: Workflow checks it before Step 0 and prints `Usage: /snort-rule-generator <attack description \| CVE-… \| T…>` |
| A11 | exit 1 in Step 6 | fixed: environment error, not an iteration; Docker/image failure BLOCKED |
| A12 | Decision with `PR: no` | fixed: SKILL.md Step 8 and `final-report.md` say files are left uncommitted in the rules repo |
| A13 | sid check before writing | fixed: Step 5 item 1 runs `next-sid --check` before the first write |
| A14 | "understanding is unconfirmed" line | removed from SKILL.md (and from Gate 1 row 11) |
| A15 | `--help` claims | fixed: `fetch_intel.py --help` exits 0; `snort.sh <sub> --help` prints usage; `test_rule.sh` usage is `--attack A [--attack A2]...`; Step 6 says to repeat the flag per trace |
| A16 | description scope | fixed: 245 chars, excludes fixing/converting existing rules, snort.lua tuning, Snort 2 (plus Suricata, Sigma, mmt-security); `docs/README.md` tagline and "Not for" line updated |
| A17 | user-supplied pcap | fixed: Edge Case in SKILL.md and a Degraded-cases row in `lab-traffic.md` (`--extra`, alert count as user evidence, mission derived from its indicators, told up front it cannot make the run COMPLETE) |

## Harness evidence (separate from the gates)

On the cyberlab FTP brute-force lab (ProFTPD; `attack.pcap` 110 frames / 8 `530` replies, `benign.pcap` 24 frames / one `230`):

- `scripts/selftest.sh --lab <lab>` → 34 cases, `RESULT PASS`: the 16 `test_rule.sh` cases (good rule and flowbits pair pass; broken keyword, orphan checker, empty file, benign-firing, never-matching, other-sid, no provenance, sha256 mismatch, bad-magic, truncated and header-only pcaps fail for their stated reason; crafted, no-lab PARTIAL and usage behave as documented), 9 scratch-rules-repo cases (register PASS; `--variant v2` register PASS with 4 pcaps, renamed sidecar keeps `original_trace`, `test_rule.sh` on the `tests/` copies gives `PASS provenance` and `RESULT PASS`; regression OK; a second rule firing on attack.pcap → `FAIL ... (differs: 1:1000002)` and re-register `FAIL pre-existing`; merge-marker and empty `expect.json` → `FAIL ... (differs: unreadable:expect.json)`), 8 missing-value cases under a 20 s watchdog (each exits 1 at once), and hardening. Run with Homebrew bash 5.3 and again with `/bin` first in `PATH` (macOS bash 3.2.57): `RESULT PASS` both times.
- `scripts/test_rule.sh` on the detection_filter rule → `PASS attack attack.pcap: 3 alert(s) for sid 1000001`, `PASS benign benign.pcap: 0 alerts for sid 1000001`, `RESULT PASS`.
- The new selftest cases bite: run against the previous commit's scripts (copied to a scratch dir, working tree untouched), 12 cases went red: `register-variant`, `variant-sidecar`, `variant-provenance` (no `--variant`), `regression-unreadable` and `regression-empty` (old regression printed `OK`, exit 0), and every `novalue-*` case of the old scripts (looped until the watchdog killed it, or died with another message); the run still terminated. Review fixes R1–R4: regression fails closed on an unreadable `expect.json`, `register_test.sh` writes it atomically (temp file + `os.replace`) and takes `--variant`, every parser checks `[ $# -ge 2 ]` before `shift 2`.
- Sensitivity: 11 hand mutations of the scripts (substring sid match, a dropped hardening flag, a writable input mount, no DAQ-error check, no analyzed check, no flowbits grep, no lint exit check, no sha256 check, no sidecar check, benign/attack checks forced to pass) each turned the matching selftest case red; every mutation was reverted.

## Not done

- With-skill and baseline eval runs of `evals/evals.json` were **not** run; triggering accuracy and end-to-end behaviour on the 7 prompts are unmeasured.
- Human review of outputs: none recorded.
