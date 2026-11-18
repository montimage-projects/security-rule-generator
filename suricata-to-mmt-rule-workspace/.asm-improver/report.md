# Skill standard — closing check (Path A)

**Skill:** `suricata-to-mmt-rule` · **Version:** 1.0.0 · **Verdict: PASS** (Gate 1 + Gate 2 on the final state, re-run after the review fixes below)

## Creation

Scaffolded with skill-creator's initializer, from the repo root (log kept in the run dir, `init_skill.log`):

```
python3 <skill-creator>/scripts/init_skill.py suricata-to-mmt-rule --path .
```

The example files it created were deleted; `SKILL.md` and `docs/README.md` were rewritten from the template, mirroring `mmt-rule-generator` (Steps 0–9, Dependency Preflight on cyberlab and mmt-rule-generator, Repo Sync, Step Completion Reports, Self-Improve). The MMT-side tools (`dpi_lookup.py`, `probe_attrs.sh`, `test_rule.sh`, `add_check.sh`, `regression.sh`, `next_rule_id.sh`, `fetch_intel.py`) and references are used from `$MRG`, not copied.

## Gate 2 — asm eval

`asm eval suricata-to-mmt-rule --json` on the final state: **overallScore 99 (A)**, min category 9.

| Category | Score |
|---|---|
| structure | 10 |
| description | 10 |
| prompt-engineering | 10 |
| context-efficiency | 9 (body 1492 words) |
| safety | 10 |
| testability | 10 |
| license | 10 |
| naming | 10 |
| pii | 10 |
| script-lint | 10 (shellcheck: 0 findings on the 2 shell scripts) |

Raised during the loop (5 iterations): 91 → 99. safety 7 → 10 and testability 7 → 10 in iteration 1, context-efficiency 7 → 9 (body 1669 → 1492 words). The `verify.json` wording and the review fixes below took the body to 1543 words (context-efficiency 7); the details moved to `references/verification.md` → *Report* and the body was tightened back to 1492 words (9).

## Gate 1

| # | Check | Status | Evidence |
|---|---|---|---|
| 1 | quick_validate, no WARNING | pass | `quick_validate.py suricata-to-mmt-rule` → exit 0, only output `Skill is valid!` |
| 2 | Frontmatter audit | pass | keys name/description/license/effort/dependencies/metadata; name = dir; quoted values |
| 3 | Body < 500 lines, < 3000 words | pass | 164 lines, 1492 words (asm count) |
| 4 | Description ≤ 250, negative clause | pass | 248 chars; "Not for writing Suricata rules, Snort rules, or MMT rules from a CVE" |
| 5 | metadata.version + author | pass | 1.0.0, Luong NGUYEN |
| 6 | docs/README.md AI-skip notice + template sections | pass | first lines; Highlights, When to Use, How It Works, Usage, Resources, Dependencies, Output |
| 7 | Script errors descriptive | pass | run in this check: `verify_conversion.sh` with no args, `--bogus`, and missing pcap paths; `suricata_parse.py` with no args, `--bogus`, and `--file /nonexistent`; `selftest.sh --bogus`. Each prints `Error: <what>. <fix>` on stderr and exits 1. `--help` exits 0 on all three. A value-taking flag given last exits 1 (selftest `verify-novalue`) |
| 8 | references/ paths exist | pass | `references/suricata-mapping.md`, `references/verification.md`, 3 scripts; the 10 `$MRG/...` paths resolve in `../mmt-rule-generator/` |
| 9 | Step reports + Repo Sync | pass | `## Workflow` → `$MRG/references/step-reports.md` (Step 3 checks named); `## Repo Sync Before Edits (mandatory)` |
| 10 | Dependency preflight | pass | `dependencies:` cyberlab and mmt-rule-generator; `asm deps discover ./suricata-to-mmt-rule --json` lists both; discovery in Step 0, acquire cyberlab at first use (Step 4) with a session, `$CL` from `skillMdPath`, release after Step 8 and on every stop. This check did not execute acquire/release; the e2e bundle's `report.md` records one acquire and a release with no errors in the implementing run |
| 11 | Human-review checks | pass (4 = n/a) | 1 one action per step with a "Done when"/RESULT line; 2 output contract in Step 8 (status line, mapping table, checks, MMT vs Suricata counts, limits, decision); 3 Markdown report + short chat version; 4 interactive report n/a (one rule per run); 5 understanding criteria in `## Acceptance Criteria` and the non-negative evals |
| 12 | Self-Improve | pass | template section after Step 9 with three tailored signal bullets (naming/description/mapping layout; MMT/Suricata image, variables, `$MRG`; dropped GAPs, `$HOME_NET`, PR) |

## Independent review (QA cycle 1)

A separate reviewer agent read the branch diff (not this report) and ran the parser, selftest, xmllint and `clang -fsyntax-only` on the host. Each finding below was reproduced before it was fixed; each fix has a selftest case that is red on the pre-fix scripts.

| # | Finding | Disposition |
|---|---|---|
| B1 | Rule text injected into the generated C and XML: a `content` with `*/ … __attribute__((constructor)) … system(…) /*` compiled into a plugin constructor; `classtype` with `-->` added an element; `--`, `-->`, `]]>` broke the XML. `compile_rule` also copies `description` (= `msg`) raw into a C string and C comment (`src/lib/gen_code.c:446,599`, found while fixing) | fixed: `xml_comment` escapes non-printable bytes, runs of `-`, `*/`, `/*`, `]]>`; `safe_description` keeps a safe charset (no `"` `\` `*` `?`); `sid`/`rev`/`gid`/`priority` numeric, `classtype` `[A-Za-z0-9_.-]+`, `--name` `[a-z0-9_]+`, else exit 2/1. The hostile fixture compiles to an object holding only the `em_s2m_*` helpers (`nm`). The MMT container now runs `--network none --cap-drop ALL --security-opt no-new-privileges --read-only`, your uid, exec tmpfs `/tmp`; `RESULT PASS` on the bundle under it. Cases `hostile-xml`, `hostile-c`, `hostile-desc`, `bad-classtype`, `bad-sid`, `bad-name` |
| B2 | Wrong conversion passes with the default `--min-alerts 1` (nocase dropped: MMT 1 / Suricata 3) | fixed: `equiv` also requires MMT ≥ Suricata on the attack trace (MMT alerts per packet); Step 6 passes `--min-alerts` = attack variants. The nocase-off mutant at `--min-alerts 1` now gives `FAIL equiv … MMT alerted less often than Suricata`, `RESULT FAIL`. Cases `equiv-*` via a `--decide` test hook |
| S1 | `flags:!R` → `tcp.flags != 4` | fixed: AND of `(tcp.<flag> == 0)`; case `flags-not` |
| S2 | CIDR, `<>`, `flow:to_client`, `http.host`, `bsize` on a GAP buffer could reach COMPLETE | fixed: CIDR, `<>`, `to_client`/`from_server`, `=>` cap PARTIAL; any TODO caps the draft at PARTIAL; `http.host` matched nocase; `bsize` on a GAP buffer → GAP; `verify_conversion.sh` FAILs on a `TODO:` left in the rule (static check, before Docker). Cases `cidr-partial`, `bidir-partial`, `toclient-partial`, `todo-caps`, `host-nocase`, `bsize-gap`, `todo-left` |
| S3 | `--var` never reached the parser; unbound `$*_PORTS` kept Suricata's yaml value | fixed: Step 1 builds `$VARS` and passes it to every `$S` call; `verify_conversion.sh` sets every unbound header variable to `any` |
| S4 | `--gate-only` wrote `RESULT PASS` | fixed: `RESULT GATE-PASS`; cases `gate-lines`, `gate-evidence` |
| S5 | GAP rules contradictory for the action | fixed: Step 3 says an `action` GAP is always BLOCKED |
| S6 | selftest gaps | fixed by the cases above (49 → 80) |
| N1 | `ttl:1-3` traceback | fixed: GAP row, exit 0; case `ttl-range-gap` |
| N2 | `$SID` used before set, clashing with the Suricata sid | fixed: `$ASMS` |
| N3 | `dns_query`, `tls_sni`, `http_request_line` not aliased | fixed; case `alias-dns-query` |
| N4 | `=>` graded as MAPPED `->` | fixed: APPROX, PARTIAL |
| N5 | Suricata uid fallback 0, gid = uid | fixed: `id -u`/`id -g suricata`, fallback 65534 |
| N6 | (found later, while porting the parser to #11) `http.header; bsize:10` → `(tcp.payload_len == 10)` MAPPED | fixed: `bsize` maps only on a MAPPED buffer, else GAP; case `bsize-approx-gap` |
| N7 | (found later, compiling 60 Snort community drafts for #11) an ICMP content drafted `(icmp.len - 8)`; MMT-DPI has no `icmp.len`, so the rule did not compile | fixed: ICMP/`ip` payload contents are APPROX, PARTIAL with a TODO and a never-matching length-0 call; cases `icmp-payload`, `icmp-no-len` |
| N8 | (from the #11 review, same shared code) an `http` rule whose only content is on the payload drafted a bare `tcp.p_payload` match: any TCP packet, any port, either direction, graded COMPLETE | fixed: `app_scope` row (APPROX, PARTIAL) + TODO when an app-layer rule has no condition on its protocol's attributes; `flow_direction` row when `to_server` has no destination port and no request-side attribute; cases `app-scope`, `flow-direction` |
| N9 | (from the #11 review) a negative `offset`/`depth` reached the C helper as a `size_t` (read before the buffer) | fixed: GAP; case `negative-offset` |
| N10 | (from the #11 review) `verify_conversion.sh` never checked the parser's status cap: an APPROX-PARTIAL draft could end `RESULT PASS` | fixed: `cap` check re-runs the parser on the original rule (same `--var`) before Docker; not COMPLETE → NOTE and at most PARTIAL; cases `cap-line`, `cap-partial` |
| N12 | (issue #16, the Snort #11 fix ported) `dsize`/payload `bsize` were graded as if every rule were TCP: an `icmp` rule drafted `icmp.len`/`icmp.payload_len` and a `udp` `bsize` `udp.payload_len` (none exist in MMT-DPI); an `ip`/`pkthdr` rule's `dsize`, `bsize` and port (and a `pkthdr` rule's content) read TCP only but were graded COMPLETE | fixed: one `map_payload_len` helper (tcp `tcp.payload_len` MAPPED; udp `(udp.len - 8)` APPROX; icmp APPROX, PARTIAL, no condition + TODO) and a `tcp_only()` check (`ip`/`pkthdr` → APPROX, PARTIAL + TODO); cases `dsize-*`, `bsize-tcp`/`-udp`/`-icmp*`/`-ip`, `ip-port`, `pkthdr-*` |
| N11 | (from the #11 review) `--var '$HOME_NET=…'` rejected by the verifier but accepted by the parser; a `\`-continued rule broke the header-variable extraction | fixed: leading `$` stripped; continuation lines joined; case `var-dollar` |
| E1 | `evidence.txt` did not record the command line | fixed: second line `# command: …`; bundle evidence regenerated |
| E2 | Bundle rows for valgrind, regression, `probe_attrs`, `check/` registration have no file in the bundle | kept as is: they come from the implementing run's work dir; `--valgrind` is now visible in the recorded command |

## Harness evidence (separate from the gates)

- `scripts/selftest.sh` (host only, no Docker) → `RESULT PASS (105 cases)`, the review cases above included: parser fixtures (content modifiers, sticky and legacy buffers, `|hex|`, escaped `;` and `"`, port lists and negation, `flags`, `dsize`, payload `bsize` and ports per protocol, `pcre` → APPROX, unknown keyword → GAP/BLOCKED, `drop` → GAP, `--file --sid`, parse and usage errors), draft XML (well-formed, header, `em_` helper, octal escapes, single CDATA end), `bash -n`, and the provenance gate on throwaway files (missing sidecar → 3; sha256, trace or origin mismatch → 2 before Docker; missing, failed, stale or malformed `verify.json` → 2).
- The new cases bite: against the pre-review scripts, the parser and gate cases above go red; the four `verify.json` cases go red against the scripts before that fix: run against the previous commit's `verify_conversion.sh` (copied to a scratch dir), `verify-missing`, `verify-failed`, `verify-stale` and `verify-notobject` go red.
- `scripts/verify_conversion.sh` on the committed bundle `experiments/2026-11-18-suricata-to-mmt-et-crimscanner-ua/` (MMT in `mmt-rulegen-dev:local`, hardened, Suricata `jasonish/suricata:7.0.17@sha256:6f915ca6…`, `--min-alerts 3 --valgrind`): `PASS todo`, `RESULT PASS`, MMT 3 / Suricata 3 alerts on the attack trace, 0 / 0 on the benign trace, both cyberlab `verify.json` entries ok (9 and 8 checks).
- Sensitivity (from the e2e run): the same rule with `nocase` turned off → `FAIL mmt-attack 1 alert(s)`, `FAIL equiv`, `RESULT FAIL`.

## Not done

- With-skill and baseline eval runs of `evals/evals.json` (8 prompts) were **not** run; triggering accuracy and end-to-end behaviour of a fresh agent are unmeasured.
- `pcre`, relative content modifiers, thresholds and flowbits are graded APPROX by the parser and were not exercised end to end.
- Human review of outputs: none recorded.
