# Final report template

Read this in Step 8. Write the report to `$WORK/report.md`; it is also the PR body. Print a short version (Result, the Checks table, Decision) in the chat. Keep the result first and every claim tied to a check that was actually run.

## Status rules

| Status | When |
|---|---|
| `COMPLETE` | rule loads (lint PASS), runtime clean, ≥1 alert on every variant's cyberlab attack trace (`lab capture`), 0 alerts on a same-protocol cyberlab benign trace, registered in `tests/`, every new regression failure classified, (PR opened if authorized) |
| `PARTIAL` | rule loads and runs, but detection, a variant from `research.md`, or false positives are UNTESTED (no-lab mode, cyberlab BLOCKED, crafted-only timing), or a WORKAROUND replaced a parsed buffer, or the PR step failed |
| `BLOCKED` | Docker or the image build failed, a GAP with no accepted workaround, or the rule never passed within the iteration cap |

A check that was not run is `UNTESTED`, never `PASS`. Do not call a rule "working" because it loads.

## Template

```markdown
# Suricata rule <sid> — <attack name>: <COMPLETE | PARTIAL | BLOCKED>

<One sentence: what the rule detects and the headline evidence, e.g. "Detects FTP password brute force (5+ `530` replies to one client in 60 s); 3 alerts on the cyberlab attack trace, 0 on the benign login.">

## How the attack works and how the rule detects it
<3–6 plain-language sentences from Step 3: the attack, the network-visible signal, the rule logic (header, flow, buffer, content, threshold, flowbits).>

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

## Artifacts
- Rule: `rules/<sid>.<short_name>.rules`
- Test: `tests/<sid>.<short_name>/` (traces, provenance, `expect.json`)
- Lab: `labs/<sid>.<short_name>/` (cyberlab mission, expectations, provenance, `out/verify.json`)
- Evidence: `$WORK/evidence/iter-<n>/` (`summary.txt` with sha256 of rule and traces, `lint.log`, `<label>.alerts.json`, `<label>.stdout.log`)
- PR: <URL | not opened: reason>

## Sources
- <CVE/ATT&CK/advisory URLs; prior-art rules cited, not copied>
- Each trace with its provenance: `lab capture` (lab dir, server image:digest, sha256 from cyberlab's `out/<trace>.provenance.json`, frames) | `crafted` (generator command; cyberlab origin `crafted (synthetic)`) | `public` (`--extra` only: URL + SHA-256). Never call a crafted trace a lab capture.

## Limits and assumptions
- <evasions the rule misses (encoding, TLS, segmentation the buffer does not cover), thresholds chosen and why, NOTE lint-perf, assumptions labelled as such, untested items>

## Decision
<the action the user must approve (e.g. merge PR <URL>); with `PR: no`, "Files left uncommitted in <rules repo>: <paths>. Review and commit them."; or "No approval needed.">
```

## Run summary

After the report, print the iteration count of Step 6 (`n/5`) and the work directory path so the user can inspect logs and evidence.
