# Batch-3 evaluation scripts (DGX)

The batch-3 evaluation reuses batch 2's harness unchanged: the pilot scripts in
`examples/2026-12-02-attack-us26/evidence/scripts/` (with the `run_one.sh` fix) and batch 2's adapted
`fp_run.sh`, `fp_score.py` and `build_mmt.sh` (`examples/2026-12-05-attack-us26-batch2/evidence/scripts/`, diffs in its
`versions.md`). On the DGX they were copied to `~/experiments/attack-us26-b3/harness/{scripts,scripts-b2}/` without edits.

| File | What it is |
|---|---|
| `env-b3.sh` | Overrides for the harness: work dir `~/experiments/attack-us26-b3/eval`, `ATT_REPO` = the b3 clone, `ATT_BUNDLE` = this bundle, the MMT Docker shim, `FP_SUBSET_DIR` = the pilot's fp-subset manifests |
| `eval3.sh` | The driver. Phases: `replay` (`cat rules/*.rules` and `rules-suricata/*.rules` in C-locale glob order into `../replay/`), `compile` (`build_mmt.sh`), `load` (Snort and Suricata lint, `mmt_sec_standalone -l`), `crossfire`, `ds` (the 6 published pcaps, pilot `run_all.sh` + `score_all.sh`), `fp` (`fp_run.sh snort suricata mmt` + `fp_score.py`), `sens` (MMT with `input.max_message_size 262144`). `PHASES="..."` selects some. |
| `crossfire3.sh` | Each full ruleset over every batch-3, batch-2 and pilot lab trace through `run_one.sh` (checksum mode none, the `snort.sh`/`suricata.sh` default), 6 jobs in parallel |
| `cf_tab.py` | Batch 2's `cf_tab2.py`: the per (engine, trace, sid) long table `../crossfire/crossfire_long.tsv` |
| `fpchar3.py` | Batch 2's `fpchar.py` with the batch-3 sids: per FP sid, alert direction as private/public endpoint classes, protocol and top ports (`../fp/per_sid_characterization.txt`; no addresses) |
| `collect3.sh` | Copies the committable aggregates (lint logs, compile summary, `.so` hashes, dropped-report counts, FP CSVs, 6-pcap per-run counts) and runs an address guard (its only hit is the "3.7.3.0" Snort version string in `fp/summary.csv`) |

`../crossfire/hits.csv` was derived on the Mac from `crossfire_long.tsv`, the lab manifests and the rule files: one row
per (engine, sid, trace) with alerts, classed as `same` (the sid's own capture), `same-technique`, `cross` (another
batch-3 attack trace), `benign` (a batch-3 benign trace) or `other-batch` (a batch-2 or pilot trace).

Order on the DGX: `. env-b3.sh; bash eval3.sh; bash collect3.sh`. The run used here took 10 minutes (2026-12-06
10:52–11:02 CET; `../crossfire/eval3.log`).

Versions: Snort 3.7.3.0 (`snort-rule-generator/snort:3.7.3.0`, image 7a0cabd7a93c), Suricata 7.0.17
(`jasonish/suricata:7.0.17@sha256:6f915ca6…`, image 0b51818c4e0a), MMT-Security 1.2.20 a78a4fd with MMT-DPI 1.10.3
6a0afb46 (`attack-us26-b2/mmt:1.2.20`, image 614da58b8547), cyberlab 123cef8, repo clone at d6b1d86 plus this bundle.
