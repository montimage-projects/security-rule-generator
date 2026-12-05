# Cross-fire: every batch-2 ruleset over every lab trace

- 293 traces (236 batch-2 lab traces, 57 pilot lab traces), each replayed by all 3 engines: 879 replays, all rc=0, checksum mode none.
- `snort_matrix.csv`, `suricata_matrix.csv`, `mmt_matrix.csv`: alerts per sid per trace.
- `hits.csv`: every (sid, trace) hit, classed as same (the rule's own attack trace), related, cross (another technique's attack trace) or benign.
- `summary.csv`: load result and hit counts per engine.
- `load/`: lint logs, MMT compile summary, `mmt_sec_standalone -l` log, `.so` hashes and MMT dropped-report counts.

Report section 5 discusses the hits on benign traces. The rules were not changed after this run.
