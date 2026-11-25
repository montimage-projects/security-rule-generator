# Research — rule 40, TCP SYN scan, false negative

## Baseline

- Original: montimage-projects/mmt-security at 1f4a603, `rules/40.TCP_SYN_scan.xml`. The test bed defines property 40 in that same file: `cmp` result **identical**.
- The report carries no `rule.xml`, so there is no XML_MISMATCH check to run; `validate_feedback.py --original` ends `RESULT VALID (4 warning(s))`, all MISSING_EVIDENCE.
- Engine: MMT-Security 1.2.22 on MMT-DPI 1.10.2, built in the review container; the fixed rule compiles with `-Werror`.

## What the rule says

Four `COMPUTE` events, all `tcp.flags == 2` (a bare SYN), from one source to one destination, each to a destination port different from the earlier ones. Two inner `THEN` operators (events 1→2 and 3→4) inside an outer `THEN`; all three carry `delay_min="0+"` and `delay_max="10"` ms.

Measured semantics (window ladder, `candidates.txt`): with one value W on all three steps, `syn-t2` (gaps 400.3 ms) stays silent at W = 800 ms and alerts at W = 900 ms. The outer step is therefore measured from the first probe to the third (2 gaps), not between neighbours: a chain of 4 probes fires when the gaps are at most about W/2. Moving only the outer delay or only the two inner ones to 1300 ms catches nothing on `syn-t2` or `syn-rate50`: all three must move together.

## Reproduction (evidence ladder)

1. Report: one sentence, two claims, no counts.
2. Shipped traces: none.
3. Lab captures (`traces.md`), original rule:

   | Trace | Probe gap | Original alerts |
   |---|---|---|
   | `syn-t3` / `syn-t4` / `syn-t5` | 9–186 µs | 97 / 97 / 97 (one per run of 4 consecutive probes) |
   | `syn-rate50` | 15–21 ms | **0** |
   | `syn-t2` | 400 ms | **0** |
   | benign, other scans | — | 0, except `service-check-burst` 6 |

4. Stock checks: rule 40 alerts only on `47.idle_scan` (5). No nmap `-sS` check exists, so recall on a real SYN scan had never been measured upstream.

**Claim 2 (slow scans) reproduces** on two lab captures: 0 alerts on a `-T2` scan and on a `--max-rate 50` scan.

**Claim 1 (shared timestamps) does not reproduce** on a capture. The fast scans fire at the maximum count, and no two probes in any lab capture share a timestamp (smallest gap 9 µs). The mechanism is real in the engine: on the edited trace `syn-t4-coarse1ms` (timestamps truncated to 1 ms) the original gives 0 and a `delay_min="0"` version gives 97. That trace is rung 4, admitted here only as evidence of a known evasion. It matters where the capture clock is coarse (millisecond timestamps, batched NIC timestamps); this run did not see such a capture point.

## Root cause

Class: **threshold** (time window). The rule's logic matches nmap's SYN probes correctly (97 alerts on 100-probe fast scans, one per run of 4 consecutive probes); it misses only because each step's time limit (10 ms) is shorter than the probe spacing of a rate-limited or polite scan. A `--boundary-attack` trace between the old and the new limit exists for both reproductions (`syn-rate50`, `syn-t2`).

Not a DPI gap: every field the rule uses (`tcp.flags`, `tcp.dest_port`, `ip.src`, `ip.dst`) is exported. Not direction: all probes come from the scanner.

## Choosing the window

Smallest window that catches `-T2` with margin: 1000 ms (first catch at 900 ms). Upper bound from the benign side: the paced service check (one connection per second) stays silent up to 1300 ms and alerts at 2500 ms (0 → 6, candidate F). 1000 ms keeps a 2× margin under a once-per-second sequence of checks.

## Trade-offs of the chosen fix

- Recall: fast scans unchanged (97), idle scan unchanged (5), both reproductions 0 → 97.
- Evasion left: scans slower than about one probe every 500 ms (`-T1`, `-T0`, a `--scan-delay` above 500 ms), and probes that share a timestamp (`delay_min="0+"` kept).
- Precision: no benign trace sits between the old and new window. A host that opens connections to 4 or more different ports of one target with gaps of 10–500 ms will now alert (for example, an FTP client in passive mode fetching several files in a row, or a Windows client contacting a domain controller on several services). Not measured here. The stock benign checks (including `48.ftp_active_benign`) do not change.
- Unchanged limit: 4 or more back-to-back connections to different ports (`service-check-burst`) already alert in the original (6), and the fix keeps them at 6. The rule cannot tell a burst of service checks from a connect sweep; this complaint does not address it.
- Engine cost: every SYN opens an instance that now waits up to 1 s instead of 10 ms. On a link with many SYNs the number of live instances grows about 100×. Not measured: the available traces are too small to time.

## Stock checks

`regression-classes.txt` classes the one check where rule 40 alerts: `47.idle_scan` is **attack**. An idle scan sends SYN probes to many ports of the target (spoofed from the zombie); rule 40's alerts on it are the documented upstream expectation.

## Commands (container paths replaced by labels)

```
recall_guard.sh --original original.xml --fixed fixed.xml --id 40 --fix-class threshold --report-type false_negative \
  --attack syn-t3=<trace> --attack syn-t4=<trace> --attack syn-t5=<trace> --attack idle-scan-stock=<trace> \
  --boundary-attack syn-rate50=<trace> --expect-attack syn-rate50=97 --reason "..." \
  --boundary-attack syn-t2=<trace> --expect-attack syn-t2=97 --reason "..." \
  --evasion-attack syn-t4-coarse1ms=<trace> \
  --benign browser-parallel=<trace> --benign service-check=<trace> --benign service-check-burst=<trace> \
  --silent ack-scan=<trace> --silent fin-scan=<trace> --silent xmas-scan=<trace> --silent null-scan=<trace> \
  --known-evasion "<shared timestamps>" --known-evasion "<slower than ~2 probes/s>" --valgrind
```
The reasons and evasion texts are printed in full in `recall-guard.txt`.
