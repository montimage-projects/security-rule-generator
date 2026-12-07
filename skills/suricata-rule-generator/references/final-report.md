# Final report template

Read this in Step 8. Write the report to `$WORK/report.md`; it is also the PR body. Print a short version (Result, the Checks table, Decision) in the chat. Keep the result first and every claim tied to a check that was actually run.

## Status rules

| Status | When |
|---|---|
| `COMPLETE` | rule loads (lint PASS), runtime clean, ≥1 alert on every variant's cyberlab attack trace (`lab capture`), 0 alerts on a same-protocol cyberlab benign trace, registered in `tests/`, every new regression failure classified, (PR opened if authorized), `check_attack_signal.py` RESULT PASS (`references/attack-signal.md`) |
| `PARTIAL` | rule loads and runs, but detection, a variant from `research.md`, or false positives are UNTESTED (no-lab mode, cyberlab BLOCKED, crafted-only timing), or a WORKAROUND replaced a parsed buffer, or the PR step failed, or a look-alike scenario its rule class requires is unavailable or still alerts (`references/lab-traffic.md` → *Look-alike scenarios*) |
| `BLOCKED` | Docker or the image build failed, a GAP with no accepted workaround, or the rule never passed within the iteration cap |

A check that was not run is `UNTESTED`, never `PASS`. Do not call a rule "working" because it loads.

The two sections *Results per trace* and *Comparison with existing rules* (`references/existing-work.md`) report what was found; they do not change these status rules. A miss on an in-scope external attack trace that was neither fixed nor explained under Limits is a gap in the report, not a pass. The *Existing-rule search* and *External traces* rows of the Checks table are informational: `none found` there never counts as UNTESTED.

## Template

```markdown
# Suricata rule <sid> — <attack name>: <COMPLETE | PARTIAL | BLOCKED>

<One sentence: what the rule detects and the headline evidence, e.g. "Detects FTP password brute force (5+ `530` replies to one client in 60 s); 3 alerts on the cyberlab attack trace, 0 on the benign login.">

Dataset labelling: <attack packets | whole session | host period | relayed traffic | unknown> — <paper or documentation URL/path> → <rule shape> (or: Dataset labelling: not a labelled dataset; `references/research-and-evidence.md` → *Dataset labelling*)

Tool modes: <tool> — <mode> → <rule id | question | not network-visible | out of scope>; … — <source URL> (or: Tool modes: no named tool; `references/research-and-evidence.md` → *Tool modes*)

## How the attack works and how the rule detects it
**Attack.** <how the attack works, from `$WORK/attack-signal.md`>

**Signal.** <protocol, direction, field/bytes, value, window; why normal traffic does not look like this>

**Rule logic.** <header, flow, buffer, content, threshold, flowbits>

**Look-alikes.** <benign traffic that resembles the signal, and whether the rule tells it apart>

**Evasions.** <known ways around the signal, and which the rule misses>

**Sources.**
- Attack: <URL fetched in this run> — <what it explains>
- Detection: <URL> — <what it says about detection> (or: none found — searched: <where>)

**References.**
- ATT&CK: <technique id> <its attack.mitre.org url> — <technique name> (or: none found — searched: <where>)
- CAPEC: <capec id> <its capec.mitre.org url> — <pattern name> (or: none found — searched: <where>; optional, drop the line if not looked up)
- CVE: <cve id> <its cve.org or nvd url> — <what it is> (or: none found — searched: <where>)

## Rules by strength
| Rule | Strength | Class | Look-alike scenarios | Look-alike estimate |
|---|---|---|---|---|
| <rule id> | <signature, heuristic, threshold, presence-only or policy, as on its Strength: line> | <class tags, or —> | <each scenario of the class with its alert count and how it ran (--benign or --extra), or "<scenario> unavailable: <reason>", or —> | <which benign traffic of a real network matches the signal and how often; — for a signature or policy rule> |

<One row per rule, signature rules first, then heuristic, threshold, presence-only and policy (`references/lab-traffic.md` → *Look-alike scenarios*).>

## Checks
| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Image | `suricata.sh info` | `INFO image <ref> <id> <version> [override]` | — |
| Feasibility | `suricata.sh keywords` / `probe <trace> <app proto>` | keywords found; app-layer flows/tx | SUPPORTED / WORKAROUND / GAP |
| Provenance | `test_rule.sh` | origin + sha256 + cyberlab verify per trace | PASS |
| Lint | `test_rule.sh` (`suricata -T -v --init-errors-fatal`) | N rules loaded = rules in the file, 0 failed, no error line, no flowbits mismatch | PASS |
| Runtime | `test_rule.sh` | exit 0, packets analyzed per trace | PASS |
| Detection | `<lab>/out/attack.pcap` (lab capture) | N alerts for sid <sid> | PASS / FAIL / UNTESTED |
| False positives | `<lab>/out/benign.pcap` (same protocol) | 0 alerts | PASS / FAIL / UNTESTED |
| Regression | `regression.sh` vs baseline (per-test tokens) | 0 unexplained new tokens; also-detects: <tests>; pre-existing: <test tokens> | PASS |
| `tests/` registration | `register_test.sh` | `PASS tests/<sid>.<name>/expect.json` | PASS |
| Existing-rule search | Step 2 search + post-generation re-check | <n> found, <n> compared / none found | — |
| Profiles | `test_rule.sh --profiles rule-test --cyberlab "$CL"` | per profile (`checksum-bad`, `pcapng`) and trace: record checked, verdict in default mode / `-k none` vs the original; flag the evaluation needs (`-k none` when `checksum-checks: auto` misses) | PASS / FAIL / NOTE / — (cyberlab unavailable) |
| External traces | `test_rule.sh --extra` | <n> traces; misses/false alerts: <list or none> | NOTE (misses: <list>) / — (none found) |

## Results per trace
| Trace | Kind | Provenance | Role | Expected | New rule <sid> | Existing rule <sid> |
|---|---|---|---|---|---|---|
| `labs/<Name>/out/attack.pcap` | generated | lab capture, sha256 <12 hex> | attack (<variant>) | ≥1 | N | N / — |
| `labs/<Name>/out/benign.pcap` | generated | lab capture, sha256 <12 hex> | benign | 0 | 0 | N / — |
| `<path or URL>` | external | repo / public / user, sha256 <12 hex> | attack (<variant>) / benign | ≥1 / 0 | N (`--extra`) | N / — |

<If there is no external trace: "External traces: None found — searched: <sources> for <terms>.">

## Comparison with existing rules
<For each compared rule: sid, rev, source URL or path (cited, never copied), how it was found (Step 2 / re-check), whether it ships disabled, the buffers, content, anchors, flow and threshold each rule uses, the variants each covers, where the counts above differ and why, and a verdict: `new rule adds coverage` | `equivalent` | `existing rule is better on <trace>` | `not comparable: <reason, e.g. not runnable here: first lint error>`. List related rules that were not compared, with the reason.>

<If there is none: "Existing rules: None found — searched: $R/rules/, <rulesets and versions> for <terms>; the post-generation re-check found none either.">

## Artifacts
- Rule: `rules/<sid>.<short_name>.rules`
- Test: `tests/<sid>.<short_name>/` (traces, provenance, `expect.json`)
- Lab: `labs/<sid>.<short_name>/` (cyberlab mission, expectations, provenance, `out/verify.json`)
- Comparison runs: `$WORK/evidence/existing-<sid>/` (one per compared existing rule)
- Evidence: `$WORK/evidence/iter-<n>/` (`summary.txt` with sha256 of rule and traces, `lint.log`, `<label>.alerts.json`, `<label>.stdout.log`)
- PR: <URL | not opened: reason>

## Sources
- <CVE/ATT&CK/advisory URLs; prior-art rules cited, not copied>
- Each trace with its provenance: `lab capture` (lab dir, server image:digest, sha256 from cyberlab's `out/<trace>.provenance.json`, frames) | `crafted` (generator command; cyberlab origin `crafted (synthetic)`) | `public` (`--extra` only: URL + SHA-256). Never call a crafted trace a lab capture.

## Limits and assumptions
- <evasions the rule misses (encoding, TLS, segmentation the buffer does not cover), thresholds chosen and why, NOTE lint-perf, assumptions labelled as such, untested items>

## Decision
<the action the user must approve (e.g. merge PR <URL>); with `PR: no`, "Files left uncommitted in <rules repo>: <paths>. Review and commit them."; or "No approval needed.". If an existing rule already detects everything the new rule does, say so here: the user may prefer to enable that rule instead.>
```

## Run summary

After the report, print the iteration count of Step 6 (`n/5`) and the work directory path so the user can inspect logs and evidence.
