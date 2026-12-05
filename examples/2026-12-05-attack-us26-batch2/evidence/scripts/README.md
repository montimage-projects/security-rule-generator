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
