# Rule 40 — Probable TCP SYN/connect scan: PARTIAL

Rule 40 should catch an nmap SYN scan. It does catch fast scans: 97 alerts on each of the default, `-T4` and `-T5` scans: one for every run of 4 consecutive probes. It misses slow ones. A `-T2` scan (400 ms between probes) and a `--max-rate 50` scan (20 ms between probes) both give 0 alerts, because every step of the rule's chain must fall within 10 ms. The fixed rule raises the window to 1000 ms on all three steps. Both slow scans then give 97 alerts. The fast scans and the stock idle scan keep their counts, and no benign trace alerts that did not alert before. The result is PARTIAL. The other half of the complaint, probes that share a timestamp, did not reproduce on any capture and is left as a declared evasion. Scans slower than about 2 probes per second still evade. One benign burst of service checks already alerted before the fix and still does.

## What was reported

One sentence, from a lab reproduction, no evidence: "rule 40 (TCP SYN scan) misses real nmap SYN scans: fast scans whose probes share a timestamp never chain, and slow scans paced beyond its window are missed." (`brief.md`, `feedback.json`).

Reproduced at rung 3, on lab captures of real nmap 7.93 against nginx (`traces.md`):
- **Slow scans: reproduced.** `syn-t2` 0 alerts and `syn-rate50` 0 alerts with the original.
- **Shared timestamps: not reproduced.** `syn-t3`, `syn-t4` and `syn-t5` give 97 alerts each, and no lab capture has two probes on one timestamp (`session-shape.txt`). Only the edited trace `syn-t4-coarse1ms` (timestamps truncated to 1 ms, rung 4) shows the effect: the original gives 0.

## How the attack works and how the rule detects it (added on 2026-11-27, after the run)

_Added for [#62](https://github.com/montimage-projects/security-rule-generator/issues/62), after the run: written from the rule files and this report, with sources limited to those already recorded in the repository. Each rule file gained a matching `Attack:` / `Signal:` / `Sources:` header comment; no rule logic changed._

### Rule 40 — TCP SYN (half-open) port scan

**Attack.** The scanner sends a TCP SYN to many ports of one target, as nmap does with `-sS`. An open port answers SYN/ACK and a closed one answers RST; the scanner then resets the half-open connection instead of completing it, so it learns which services listen without opening full connections. Timing templates (`-T0` to `-T5`) and `--max-rate` set how far apart the probes are.

**Signal.** TCP, scanner to target: packets with flags exactly SYN (`tcp.flags == 2`) from one source address to one destination address, to four different destination ports in a row, with a chain that fires when the probes are at most about 500 ms apart. Distinctive because an ordinary client opens connections to one or two service ports of a host, not to a run of different ports within a second.

**Rule logic.** Two nested THEN operators, each step with `delay_min="0+"` and `delay_max="1000"` ms: event 1 is a SYN; event 2 a SYN to another port with the same source and destination addresses; event 3 and event 4 SYNs to ports different from all earlier ones, same addresses. The outer step is measured from the first probe to the third, so the 1000 ms window means gaps of about 500 ms at most. The review raised `delay_max` from 10 ms to 1000 ms on all three steps, which catches `-T2` (400 ms between probes) and `--max-rate 50` (20 ms) scans; the conditions are unchanged.

**Look-alikes.** Five back-to-back service checks to five ports of one host alert, before and after the fix (6 to 6); to this rule such a burst looks like a connect sweep. Parallel browser connections and a spaced service check stay silent, and ACK, FIN, XMAS and NULL scans do not trigger it. Not tested: a client that connects to four or more ports of one host 10 to 500 ms apart now alerts, for example passive-mode FTP transfers in a row or a Windows client talking to a domain controller.

**Evasions.** Not tested (no trace): scans slower than about one probe per 500 ms, such as `-T1` (15 s) and `-T0` (5 min). Measured on an edited trace only: probes recorded on the same timestamp never chain because `delay_min="0+"` is kept (timestamps truncated to 1 ms: 0 alerts); the lab captures never showed shared timestamps. Unchanged and not tested: a scan spread over several sources, and IPv6.

**Sources.**
- Attack: https://nmap.org/book/man-port-scanning-techniques.html — describes the half-open SYN scan (-sS) and the timing templates and --max-rate that set the probe spacing the review measured
- Detection: none found — searched: the run's report.md, research.md, README.md and brief.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CVE: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json


## Root cause

Class: `threshold`. The rule's conditions match SYN probes correctly. Its `delay_max` of 10 ms is shorter than the probe spacing of a rate-limited or polite scan. The window ladder shows how the engine applies the limit: the outer step runs from the first probe to the third, so a chain fires only when probe gaps are at most about half the window. `syn-t2` is missed at 800 ms and caught at 900 ms (`candidates.txt`, `research.md`).

## Fix options

Measured on the same traces (`candidates.txt`).

| Option | syn-rate50 | syn-t2 | edited shared-timestamp trace | Benign | Decision |
|---|---|---|---|---|---|
| A — window 100 ms | 0 → 97 | 0 → 0 | 0 | unchanged | rejected: `-T2` still missed |
| B — window 500 ms | 0 → 97 | 0 → 0 | 0 | unchanged | rejected: `-T2` still missed |
| **C — window 1000 ms** | 0 → 97 | 0 → 97 | 0 | unchanged | **chosen** |
| D — `delay_min` 0+ → 0 only | 0 | 0 | 0 → 97 | unchanged | rejected: misses both lab reproductions |
| E — C + `delay_min` 0 | 0 → 97 | 0 → 97 | 0 → 97 | unchanged | not applied: rung-4 evidence only (`questions.md` #2) |
| F — window 2500 ms | 0 → 97 | 0 → 97 | 0 | `service-check` 0 → 6 | rejected: new false positive |

## Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Request is a valid report | `feedback-validation.txt` | `RESULT VALID (4 warning(s))`, all MISSING_EVIDENCE | PASS |
| Original = test bed | `cmp` with the fork's file at 1f4a603 | identical | PASS |
| Compile (-Werror) | `recall-guard.txt` | `fixed rule 40 built with -Werror` | PASS |
| Recall, fast scans and idle scan | `recall-guard.txt` | 97 → 97 (×3), 5 → 5 | PASS |
| Reported miss | `recall-guard.txt`, boundary traces | `syn-rate50` 0 → 97, `syn-t2` 0 → 97, expected ≥ 97 | PASS |
| Threshold bounded | `recall-guard.txt` | `boundary trace(s) still alert: syn-rate50 syn-t2` | PASS |
| False positives | `recall-guard.txt`, three benign traces | two at 0 → 0; `service-check-burst` 6 → 6 | PARTIAL (FP_REMAINS) |
| Other scan types stay silent | `recall-guard.txt`, ACK, FIN, XMAS, NULL (`--silent`) | 0 → 0 on each | PASS |
| Memory errors | `recall-guard.txt` | `PASS valgrind  14 run(s) clean` | PASS |
| Guard verdict | `recall-guard.txt` | `VERDICT PARTIAL (FP_REMAINS, KNOWN_EVASION)` | PARTIAL |
| Regression, other rules | `regression-diff.txt` | 97 checks in both snapshots; no alert line of any other rule changed | PASS |
| Regression, rule 40 | `regression-diff.txt` | `47.idle_scan` (attack) 5 → 5; `VERDICT COMPLETE` | PASS |
| Bundle leak check | `check_bundle.sh --deny-file <agent-built deny file>` | `RESULT CLEAN` | PASS |

Status is the worst of the two verdicts: PARTIAL.

## Results per trace

Alerts of rule 40, original rule → fixed rule (`recall-guard.txt`).

| Trace label | Kind | Before | After |
|---|---|---|---|
| `syn-t3` | attack, lab capture | 97 | 97 |
| `syn-t4` | attack, lab capture | 97 | 97 |
| `syn-t5` | attack, lab capture | 97 | 97 |
| `idle-scan-stock` | attack, stock check | 5 | 5 |
| `syn-rate50` | boundary attack, lab capture | **0** | 97 |
| `syn-t2` | boundary attack, lab capture | **0** | 97 |
| `syn-t4-coarse1ms` | evasion evidence, EDITED | 0 | 0 |
| `browser-parallel` | benign, lab capture | 0 | 0 |
| `service-check` | benign, lab capture | 0 | 0 |
| `service-check-burst` | benign, lab capture | 6 | 6 |
| `ack-scan`, `fin-scan`, `xmas-scan`, `null-scan` | other rules' traffic, lab captures | 0 | 0 |

## Regression on the stock checks

Two snapshots of the whole rule set over the 97 stock checks, one with the original rule 40 and one with the fixed rule (`regression-before.txt`, `regression-after.txt`, `regression-diff.txt`).

- Other rules: no alert line changed.
- Rule 40 alerts on one check, `47.idle_scan`, classed attack (`regression-classes.txt`): 5 → 5.
- No `EXPECT` line: an upstream pull request needs no expect-file update. It should add an nmap `-sS` check (fast and `-T2`), since the stock set has none.

## Artifacts

- Fixed rule: `rules/40.TCP_SYN_scan.xml` (property id 40; its header comment says what changed)
- Original: `rules/40.TCP_SYN_scan.upstream.xml`
- Request: `brief.md`, `feedback.json`, `feedback-validation.txt`
- Audit: `research.md`; traces: `traces.md`, `session-shape.txt`
- Saved outputs: `recall-guard.txt`, `candidates.txt`, `regression-before.txt`, `regression-after.txt`, `regression-diff.txt`, `regression-classes.txt`
- Unattended choices: `questions.md`

## Limits and assumptions

- **Known evasion, edited trace only: shared timestamps (KNOWN_EVASION).** `delay_min="0+"` is kept, so probes recorded on one timestamp never chain. `syn-t4-coarse1ms` gives 0 → 0. A `delay_min="0"` version catches it (candidate E, 0 → 97), but no capture showed the condition, and the brief admits edited traces only as evasion evidence.
- **Known evasion, no trace: slow scans (KNOWN_EVASION).** A chain fires only when probes are at most about 500 ms apart. `-T1` (15 s), `-T0` (5 min), or any scan delay above about 500 ms still evades. Catching those needs a per-source count of distinct ports over minutes, which this sequence rule was not tried for here.
- **Remaining false positive, measured (FP_REMAINS).** Five back-to-back service checks to five ports alert both before and after (6 → 6). For rule 40, such a burst looks the same as a connect sweep.
- **Not measured: benign traffic between the old and new window.** A client that connects to 4 or more different ports of one host 10–500 ms apart now alerts. Examples are FTP passive-mode transfers in a row and a Windows client contacting a domain controller. No such trace was captured. `48.ftp_active_benign` is unchanged.
- **Not measured: engine cost.** Each SYN's instance now lives up to 1 s instead of 10 ms.
- This is a lab reproduction, not field data. Memory checking is valgrind only.
- `check_bundle.sh` ran with a deny file built by the reviewing agent, not by the operator.

## Decision

Adopt the fixed rule as PARTIAL. Next steps:

1. Upstream pull request: the fixed rule, plus new stock checks for an nmap `-sS -T4` and `-T2` scan. No existing expect file changes.
2. Before deploying on busy links, measure the engine's instance count and memory with the 1000 ms window. Also capture a passive-mode FTP session and a domain-controller logon to size the new false-positive surface.
3. If a deployment's capture clock is coarse (millisecond timestamps), apply candidate E (`delay_min="0"`) and verify it on a capture from that probe.

Unattended choices (`questions.md`): window 1000 ms; `delay_min` kept at `0+`; `service-check-burst` kept as a benign trace; idle scan passed as an attack trace; the lab's built image kept; nothing committed.
