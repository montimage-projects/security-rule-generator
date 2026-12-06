# Batch-2 rules on the 6 published dataset pcaps

Re-run 2026-12-06 with the revised rules; see `../refresh-diff.md`. Detection is unchanged. Only Suricata's `detection_filter` alert counts moved, which is run-to-run variance.

The 6 pcaps belong to the pilot's techniques, not to the 41 batch-2 captures. This replay is a cross-capture check: a hit here is not a batch-2 detection.
It uses the pilot `run_all.sh` / `score_all.sh` with the same settings.

- `detection.csv`: any-alert detection and Type-P flow recall, strict and pair, per pcap and ruleset.
- `scores.csv`: scores in the pilot's format.
- `per_sid.csv` and `runs/<ruleset>/<pcap>/`: per-sid counts and run status.
- `mmt-msgsize262144/`: the MMT re-run with `input.max_message_size` 262144, with identical counts.
