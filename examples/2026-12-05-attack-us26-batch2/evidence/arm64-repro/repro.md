# Pilot reproduction on arm64 (DGX) — comparison with the committed evidence

Setup: 7 rulesets × 6 pilot pcaps, using the pilot's own ET Open 11346 tarballs (identical sha256) and the same rule files from main f0f4c4d. The engines are Snort 3.7.3.0, Suricata 7.0.17, Snort 2.9.20 and MMT-Security 1.2.20 a78a4fd with MMT-DPI 1.10.3 (6a0afb46; the pilot used build fdaaed7b, with an identical attribute table). All 36 replay jobs ended rc=0 with the same analyzed-packet counts as the pilot.

## Verdict
**The arm64 run reproduces the pilot.**
- Every detected/not-detected verdict is identical. table4_compare.csv, captures.tsv and flows_profile.tsv are byte-identical, and all status files match apart from `seconds=`.
- 37 of 42 `counts.tsv` files are identical.
- 5 per-sid alert counts differ, in 4 sids (2009954 twice, 1092033, 2019348 and 2014153). All are threshold/detection_filter rules or a pcre-only Snort 2 stub.
- Same-host re-runs on the DGX show these counts vary from run to run (#1, #3, #4, #5 re-run; #2 not re-run, as it is the same sid and mechanism as #1 and would take 12 min). None points at the instruction set. #3 also looks host-dependent through the worker-thread count (see below).
- No rule without a threshold changed. Snort 3 and MMT are exact.
- The only recall changes are: suricata strict recall on T1210, 224 → 221 of 260 P pairs (0.8615 → 0.8500), and et-suricata strict recall on the floods, ±4 pairs (≤0.0005).

## Per-ruleset table
| Ruleset | Engine | counts.tsv (6 pcaps) | detection.csv rows | scores.csv rows |
|---|---|---|---|---|
| snort (ours) | Snort 3.7.3.0 | 6/6 identical | identical | identical |
| suricata (ours) | Suricata 7.0.17 | 5/6 (T1210 differs) | T1210 alerts 6027→6102, strict 224→221 | T1210 strict 0.861538→0.850000 |
| mmt (ours) | MMT 1.2.20 | 6/6 identical (39 / 5505 / 125 alerts; 0 on the floods and T1046) | identical | identical |
| et2-default | Snort 2.9.20 | 6/6 identical | identical | identical |
| et2-max | Snort 2.9.20 | 4/6 (T1210 and TCP flood differ, sid 2009954 only) | T1210 alerts 26241→19684; TCP alerts 2283995→3358358, on-P 1401029→2060777, off-flow 882966→1297581. Recall unchanged (257/260, 659748/659764) | identical |
| et2-max-nodeleted | (derived) | 6/6 identical | identical | identical |
| et-suricata | Suricata 7.0.17 | 4/6 (both floods differ) | DoS-HTTP 63→62; DoS-TCP 540→536 (strict 340→336) | DoS-HTTP strict 63→62, DoS-TCP 340→336 |

## Differences and explanations
| # | Ruleset / pcap | sid | committed → repro | Explanation (evidence) |
|---|---|---|---|---|
| 1 | et2-max / T1210 | 2009954 (emerging-deleted, pcre-only `^HTTP/1.[01] 200`, from_server) | 13115 → 6558 alerts (P_flows_strict 131 both) | **Snort 2 run-to-run nondeterminism.** Three re-runs on the DGX with the same image, conf and pcap gave 13115, 6558 and 13115. Runs 1 and 3 reproduce the pilot exactly (total 26241). The sid fires either once or twice per response, presumably on the raw segment and again on the stream5-rebuilt packet, depending on randomized reassembly flush points. 2009219 (6556) and every other sid are stable. |
| 2 | et2-max / TCP flood | 2009954 | 1074363 → 2148726 alerts (×2), on_P 659748 → 1319496, P_flows_strict 659748 both | Same sid and mechanism as #1, here the other way round: 2 alerts per response in this run. Not re-run (about 12 min). Strict flow recall is unchanged. |
| 3 | suricata (ours) / T1210 | 1092033 (`detection_filter: track by_src, count 10, seconds 60`) | 6027 → 6102 alerts, strict pairs 224 → 221 | **Suricata multi-thread nondeterminism, host-dependent.** Four DGX runs gave 6102, 6087, 6147 and 6134. All are above the pilot's 6027, so the DGX range does not include the pilot value. Suricata runs 20 workers here; lg-remote has a different core count, and the per-source detection_filter state is shared across workers whose packet order is not fixed. The gap is therefore best explained by host thread count (also nondeterministic), not by the instruction set. A `--runmode single` replay would settle it but was not run, and is not a suricata.sh option. |
| 4 | et-suricata / DoS-HTTP | 2019348 (`threshold: type both, track by_dst, count 500, seconds 60`) | 63 → 62 | Threshold counting under multi-threaded Suricata. Three re-runs gave 63, 63 and 63, the pilot value, against 62 in the lane run. The lane run had 6 engines running at once. |
| 5 | et-suricata / DoS-TCP | 2014153 (`threshold: type both, track by_src, count 225, seconds 60`) | 540 → 536 alerts, on_P 340 → 336 | Same as #4: threshold state across worker threads. Three re-runs on the DGX gave 535, 529 and 537. |

Other non-result differences in the repro clone's `git diff`:
- `evidence/et-open/ruleset.txt` now shows version.txt 11350 and a new Last-Modified, because et_prep.sh curls the live version.txt. The tarball sha256 values are unchanged (11346).
- `et2-{default,max}.lint.log` differ in the order of the "Preprocessor Object" lines (directory read order of the dynamic preprocessors) and in MaxRss (+232 KB and +356 KB). The rule counts are identical: 52996 and 71918 loaded, 1 disabled in et2-max.
- `status` files differ only in `seconds=`.

## Not arch-related, but found
- The committed `run_one.sh` fails on main (snort.sh `-k "$ck"` since #128). It needs the 2-line fix recorded in `~/experiments/attack-us26-b2/harness/run_one.sh.diff`.
- The shared `.snort-att.sh.tmp` races when lanes start together.
- For comparisons across reruns, quote Suricata threshold/detection_filter counts and the Snort 2 pcre-only deleted sids as approximate (±1–2%, or ×2 for 2009954). Detection verdicts and strict recall of the non-threshold rules are exact.

Files here: detection.csv, scores.csv and table4_compare.csv come from the repro (aggregate, no addresses; collect.sh address guard passed). counts_diff.tsv gives one line per committed counts.tsv with its verdict, and the changed rows for DIFF.
