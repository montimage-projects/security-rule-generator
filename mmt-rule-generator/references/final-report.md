# Final report template

Read this in Step 8. Write the report to `$WORK/report.md`; it is also the PR body. Print a short version (Result, the Checks table, Decision) in the chat. Keep the result first and every claim tied to a check that was actually run.

## Status rules

| Status | When |
|---|---|
| `COMPLETE` | rule compiled, runtime clean, ≥1 alert on every variant's attack pcap, 0 alerts on a same-protocol benign pcap, registered in `check/`, every new regression failure classified, (PR opened if authorized) |
| `PARTIAL` | rule compiled and runs, but detection, any variant from `research.md`, or false positives are UNTESTED, or a workaround replaced a missing DPI field, or the PR step failed |
| `BLOCKED` | DPI gap with no accepted workaround, or the rule never passed compile/runtime within the iteration cap |

A check that was not run is `UNTESTED`, never `PASS`. Do not call a rule "working" on the strength of compiling alone.

## Template

```markdown
# Rule <id> — <attack name>: <COMPLETE | PARTIAL | BLOCKED>

<One sentence: what the rule detects and the headline evidence, e.g. "Detects Log4Shell JNDI lookups in HTTP URI/User-Agent; 4 alerts on the attack pcap, 0 on benign HTTP.">

## How the attack works and how the rule detects it
<3–6 plain-language sentences from Step 3: the attack, the network-visible signal, the rule logic (events, window, back-references).>

## Checks
| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| DPI declared | `dpi_lookup.py check <attrs>` | n/n found | PASS |
| DPI extracted | `probe_attrs.sh <pcap> <attrs>` | counts | PASS / UNTESTED |
| Compile (-Werror) + lint | `test_rule.sh` | built, no warning | PASS |
| Runtime | `test_rule.sh` | exit 0 on every pcap | PASS |
| Detection | `<attack pcap>` (source URL / lab) | N alerts | PASS / FAIL / UNTESTED |
| False positives | `<benign pcap>` (same protocol?) | 0 alerts | PASS / FAIL / UNTESTED |
| Regression | `regression.sh` vs baseline | 0 unexplained new failures; new-rule hits: <pcap: TP registered / FP fixed>; pre-existing: <names> | PASS |
| `check/` registration | `add_check.sh` → `make _check.<name>` | `=> OK` | PASS |

## Artifacts
- Rule: `rules/<id>.<short_name>.xml`
- Test: `check/pcap/<id>.<short_name>.pcap`, `check/expect/<id>.<short_name>.csv`
- Lab: `check/lab/<id>.<short_name>/` (cyberlab mission, expectations, provenance; if any)
- DPI request: `docs/dpi-requests/<id>.<short_name>.md`, issue <URL | NOT FILED: reason> (if any)
- PR: <URL | not opened: reason>

## Sources
- <CVE/ATT&CK/advisory URLs>
- Each pcap with its provenance: `repo` (path) | `public` (URL + SHA-256) | `lab capture` (lab dir, server image:version, sha256 from cyberlab's `out/<trace>.provenance.json`) | `crafted` (generator script; cyberlab origin `crafted (synthetic)`). Never call a crafted pcap a lab capture.

## Limits and assumptions
- <evasions the rule misses (encoding, fragmentation, TLS), thresholds chosen and why, assumptions labelled as such, untested items>

## Decision
<the action the user must approve (e.g. merge PR <URL>, review DPI issue <URL>), or "No approval needed.">
```

## Run summary

After the report, print the iteration count of Step 6 (`n/5`) and the work directory path so the user can inspect logs.
