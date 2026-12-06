# Cross-fire: every batch-2 ruleset over every lab trace

Re-run 2026-12-06 with the revised rules (MMT 361/362 rev 2, Snort 1091306 rev 2 without helper 1091308, Suricata 1092371 rev 2 without helper 1092373); `../refresh-diff.md` compares it with the 2026-12-05 run.

- 321 traces (264 batch-2 lab traces, of which 28 are the new real-protocol traces in `lab/shared/`, plus 57 pilot lab traces), each replayed by all 3 engines: 963 replays, all rc=0, checksum mode none.
- `snort_matrix.csv`, `suricata_matrix.csv`, `mmt_matrix.csv`: alerts per sid per trace (lab_dir `shared` = the new traces).
- `hits.csv`: every (sid, trace) hit, classed as same (the rule's own technique), related, cross (another technique's attack trace) or benign-trace.
- `summary.csv`: load result and hit counts per engine.
- `load/`: lint logs, MMT compile summary, `mmt_sec_standalone -l` log, `.so` hashes and MMT dropped-report counts.

The 28 shared traces add no hit on a benign trace: their 12 benign traces (`forced-auth/benign`, `forced-auth/wan-benign`, `loic/benign`, `samba-ad/benign` and the 8 `benign-noise` scenarios) give 0 alerts on all three engines. Report section 5 discusses the hits on benign traces; they are the same 27 as on 2026-12-05.
