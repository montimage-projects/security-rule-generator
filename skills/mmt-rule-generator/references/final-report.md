# Final report template

Read this in Step 8. Write the report to `$WORK/report.md`; it is also the PR body. Print a short version (Result, the Checks table, Decision) in the chat. Keep the result first and every claim tied to a check that was actually run.

## Status rules

| Status | When |
|---|---|
| `COMPLETE` | rule compiled, runtime clean, ≥1 alert on every variant's attack pcap, 0 alerts on a same-protocol benign pcap, registered in `check/`, every new regression failure classified, (PR opened if authorized), `check_attack_signal.py` RESULT PASS (`references/attack-signal.md`) |
| `PARTIAL` | rule compiled and runs, but detection, any variant from `research.md`, or false positives are UNTESTED, or a workaround replaced a missing DPI field, or the PR step failed, or a look-alike scenario its rule class requires is unavailable or still alerts (`references/lab-traffic.md` → *Look-alike scenarios*) |
| `BLOCKED` | DPI gap with no accepted workaround, or the rule never passed compile/runtime within the iteration cap |

A check that was not run is `UNTESTED`, never `PASS`. Do not call a rule "working" on the strength of compiling alone.

The two sections *Results per trace* and *Comparison with existing rules* (`references/existing-work.md`) report what was found; they do not change these status rules. A miss on an in-scope external attack trace that was neither fixed nor explained under Limits is a gap in the report, not a pass. The *Existing-rule search* and *External traces* rows of the Checks table are informational: `none found` there never counts as UNTESTED.

## Template

```markdown
# Rule <id> — <attack name>: <COMPLETE | PARTIAL | BLOCKED>

<One sentence: what the rule detects and the headline evidence, e.g. "Detects Log4Shell JNDI lookups in HTTP URI/User-Agent; 4 alerts on the attack pcap, 0 on benign HTTP.">

Dataset labelling: <attack packets | whole session | host period | relayed traffic | unknown> — <paper or documentation URL/path> → <rule shape> (or: Dataset labelling: not a labelled dataset; `references/research-and-evidence.md` → *Dataset labelling*)

Tool modes: <tool> — <mode> → <rule id | question | not network-visible | out of scope>; … — <source URL> (or: Tool modes: no named tool; `references/research-and-evidence.md` → *Tool modes*)

## How the attack works and how the rule detects it
**Attack.** <how the attack works, from `$WORK/attack-signal.md`>

**Signal.** <protocol, direction, field/bytes, value, window; why normal traffic does not look like this>

**Rule logic.** <events, order, back-references, window>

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
| DPI declared | `dpi_lookup.py check <attrs>` | n/n found | PASS |
| DPI extracted | `probe_attrs.sh <pcap> <attrs>` | counts | PASS / UNTESTED |
| Compile (-Werror) + lint | `test_rule.sh` | built, no warning | PASS |
| Runtime | `test_rule.sh` | exit 0 on every pcap | PASS |
| Detection | `<attack pcap>` (source URL / lab) | N alerts | PASS / FAIL / UNTESTED |
| False positives | `<benign pcap>` (same protocol?) | 0 alerts | PASS / FAIL / UNTESTED |
| Regression | `regression.sh` vs baseline | 0 unexplained new failures; new-rule hits: <pcap: TP registered / FP fixed>; pre-existing: <names> | PASS |
| `check/` registration | `add_check.sh` → `make _check.<name>` | `=> OK` | PASS |
| Existing-rule search | Step 2 search + post-generation re-check | <n> found, <n> compared / none found | — |
| Profiles | `cyberlab profile <lab> --set rule-test` + `test_rule.sh --profiles rule-test` | per profile (`checksum-bad`, `pcapng`) and trace: record checked, verdict vs the original (one run: no checksum switch) | PASS / FAIL / NOTE / — (cyberlab unavailable) |
| External traces | `test_rule.sh` comparison run (`compare/new.txt`) | <n> traces; misses/false alerts: <list or none> | NOTE (misses: <list>) / — (none found) |

## Results per trace
| Trace | Kind | Provenance | Role | Expected | New rule <id> | Existing rule <eid> |
|---|---|---|---|---|---|---|
| `check/lab/<id>.<short_name>/out/attack.pcap` | generated | lab capture, sha256 <12 hex> | attack (<variant>) | ≥1 | N | N / — |
| `check/lab/<id>.<short_name>/out/benign.pcap` | generated | lab capture, sha256 <12 hex> | benign | 0 | 0 | N / — |
| `<path or URL>` | external | repo / public, sha256 <12 hex> | attack (<variant>) / benign | ≥1 / 0 | N | N / — |

<If there is no external trace: "External traces: None found — searched: <sources> for <terms>.">

## Comparison with existing rules
<For each compared rule: `rules/<eid>.<name>.xml` (or sid/rev + URL for a Snort/Suricata rule, cited, never copied), how it was found (Step 2 / re-check), the indicators each rule checks, the variants each covers, where the counts above differ and why, and a verdict: `new rule adds coverage` | `equivalent` | `existing rule is better on <trace>` | `not comparable: <reason>`. List related rules that were not compared, with the reason.>

<If there is none: "Existing rules: None found — searched: rules/*.xml for <terms and attributes>, plus <rulesets>; the post-generation re-check found none either.">

## Artifacts
- Rule: `rules/<id>.<short_name>.xml`
- Test: `check/pcap/<id>.<short_name>.pcap`, `check/expect/<id>.<short_name>.csv`
- Comparison runs: `$WORK/compare/` (`new.txt`, `existing-<eid>.txt`)
- Lab: `check/lab/<id>.<short_name>/` (cyberlab mission, expectations, provenance; if any)
- DPI request: `docs/dpi-requests/<id>.<short_name>.md`, issue <URL | NOT FILED: reason> (if any)
- PR: <URL | not opened: reason>

## Sources
- <CVE/ATT&CK/advisory URLs>
- Each pcap with its provenance: `repo` (path) | `public` (URL + SHA-256) | `lab capture` (lab dir, server image:version, sha256 from cyberlab's `out/<trace>.provenance.json`) | `crafted` (generator script; cyberlab origin `crafted (synthetic)`). Never call a crafted pcap a lab capture.

## Limits and assumptions
- <evasions the rule misses (encoding, fragmentation, TLS), thresholds chosen and why, assumptions labelled as such, untested items>

## Decision
<the action the user must approve (e.g. merge PR <URL>, review DPI issue <URL>), or "No approval needed.". If an existing rule already detects everything the new rule does, say so here: the user may not want a duplicate.>
```

## Run summary

After the report, print the iteration count of Step 6 (`n/5`) and the work directory path so the user can inspect logs.
