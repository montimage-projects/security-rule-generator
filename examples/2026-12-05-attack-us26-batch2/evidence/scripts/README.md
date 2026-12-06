# Batch-2 evaluation scripts (DGX)

These are the pilot harness (`examples/2026-12-02-attack-us26/evidence/scripts/`) with three adapted copies, plus the
drivers that ran the batch-2 evaluation on the DGX. `../versions.md` lists every change against the pilot scripts.

| File | What it is |
|---|---|
| `env-b2.sh` | Overrides of the pilot `env.sh` for the DGX (dataset, work dir, repo clone, MMT shim, Snort 2 image) |
| `env-eval.sh` | On top of `env-b2.sh`: the evaluation work dir and `ATT_BUNDLE` = this bundle |
| `run_one.sh` + `.diff` | The pilot script with the two-line `-k "$ck"` fix (now also applied to the pilot copy) |
| `fp_run.sh` + `.diff` | Pilot FP driver: `mmt-run` is a real directory for the MMT Docker shim, ET links only if present |
| `fp_score.py` + `.diff` | Pilot FP scorer: `BUNDLE` from `$ATT_BUNDLE`, fp-subset manifests from `$FP_SUBSET_DIR` |
| `patch_b2.py` | Applies the fp_run.sh/fp_score.py edits to a fresh copy |
| `crossfire.sh`, `cf_tab.py` | Every batch-2 ruleset over every lab trace, then the per-sid × trace table (`../crossfire/`) |
| `ds_replay.sh` | Batch-2 rulesets over the 6 published dataset pcaps with the pilot `run_all.sh` / `score_all.sh` (`../pilot-pcaps/`) |
| `fp_b2.sh` | Batch-2 rulesets over the CSE-CIC-IDS2018 benign subset (`../fp/`) |
| `fpchar.py` | Counts, per top FP sid, the alert directions and private/public endpoints (`../fp/per_sid_characterization.csv`) |
| `mmt_sens.sh` | MMT sensitivity run with `input.max_message_size` 262144 |

Order: `. env-b2.sh; . env-eval.sh`, then `crossfire.sh`, `ds_replay.sh`, `fp_b2.sh` (with `fp_score.py --rulesets snort,suricata,mmt`), `mmt_sens.sh`.
Snort 3 and Suricata replays use checksum mode none, the `snort.sh` / `suricata.sh` default.

## 2026-12-06 re-evaluation (revised rules)

The same procedure was run again in a new work dir (`eval2`), with the revised rules and the 28 new `lab/shared` traces added to the cross-fire. `../refresh-diff.md` has the results.

| File | What it is |
|---|---|
| `env-eval2.sh` | Like `env-eval.sh`, with `ATT_EXP=eval2` and `FP_SUBSET_DIR` set to the pilot's fp-subset manifests |
| `reeval.sh` | The driver, run in this order: replay files (`cat rules/*.rules` in C-locale glob order, as on 2026-12-05), `build_mmt.sh`, load checks, `crossfire.sh` (shared traces appended to `b2lab.txt`), `ds_replay.sh`, `fp_b2.sh` + `fp_score.py`, `mmt_sens.sh` + `fp_score.py --rulesets mmt`. The phase scripts run unchanged, with `env-eval2.sh` sourced in place of `env-eval.sh`. |
| `ctl.sh` | Control run: the **2026-12-05** `suricata.rules` replayed again on the FP subset and the 6 dataset pcaps. It measures Suricata's run-to-run variance apart from the rule changes. |
| `collect2.sh` | Copies the aggregates (lint logs, compile summary, `.so` hashes, dropped-report counts, FP CSVs, dataset-pcap runs) and runs an address guard |
| `cf_tab.py` | Now reads the work dir from `$E` (default `eval`) |
| `agg_cf.py` | Cross-fire long table -> `*_matrix.csv`, `hits.csv` and the summary counts. Run on the 2026-12-05 long table, it reproduces the committed 2026-12-05 matrices and `hits.csv` byte for byte. |
| `agg_ds.py`, `mk_sidmap.py` | `pilot-pcaps/per_sid.csv` from `runs/*/*/counts.tsv`. This reproduces the 2026-12-05 file byte for byte. |
| `cfdiff.py` | Per (engine, trace, sid) alert differences between two cross-fire long tables |
| `fpchar.py` | Now reads `$FP_OUT`; adds the sids 1092222 and 1092223 |

Order: `bash reeval.sh` (all phases; `PHASES="..."` selects some), `bash ctl.sh`, `bash collect2.sh`, then on the Mac `agg_cf.py` / `agg_ds.py`.
