# Harness: CIC-IDS2017 Thursday vs Asad et al. (IJIS 2024), issue #90

Every replay, build, parse and scoring step runs on the Linux replay host (lg-remote: Ubuntu x86_64, 16 cores,
31 GB, Docker), never on macOS. The Mac only edits files and runs ssh/rsync. Paths come from `env.sh`
(CIC_DATA, CIC_CNS, CIC_PCAP, CIC_EXP, CIC_REPO, CIC_BUNDLE, MMT_SEC, MMT_DPI_LIB, SNORT2_IMAGE, CIC_HOME_NET).
The harness was copied and parameterised from `examples/2026-12-02-attack-us26/evidence/scripts/` (alerts.py,
run_one.sh, et_prep.sh, build_mmt.sh) and `examples/2026-11-19-tii-ssrc-23/evidence-full/scripts/` (strict/pair
attribution, stream-aggregate-then-delete). Those bundles were not edited.

| Script | What it does |
|---|---|
| `env.sh` | Paths and HOME_NET (192.168.10.0/24). Override any variable in the environment. |
| `labels.py build` | Parses both Thursday label sets into `$CIC_EXP/labels/{orig,cns}.tsv.gz` (one row per CSV flow: 5-tuple, UTC window, label, class, attempted). Writes `evidence/labels/*.csv`. Original-label quirks it handles: latin-1 en-dash, leading-space column names, 288,602 empty rows, d/m/yyyy dates, minute-only timestamps, 12-hour clock without AM/PM in the afternoon file, ADT = UTC−3, duplicate rows (kept). |
| `labels.py offsets <syn.txt>` | Label time minus pcap SYN time for TCP flows whose 5-tuple appears once in both, to `evidence/labels/offsets.csv`. |
| `validate_scorer.py` | Scores synthetic oracle and null alert tables built from the labels: `evidence/labels/scorer_validation.csv`. Must print VALIDATION PASS before anything else is scored. |
| `et_prep.sh` | Downloads ET Open (Suricata 7.0.17 and Snort 2.9.0) and the Snort 3 community ruleset. Builds et-suricata, et-snort3 (snort2lua conversion), community-snort3 and et-snort2 (Snort 2.9.20). Runs the load tests and writes `evidence/rulesets/`. |
| `snort3_vars.sh` | The Snort 3 `--lua` chunk that sets HOME_NET / EXTERNAL_NET / *_SERVERS. |
| (et-snort3 thresholds) | snort2lua moves every `threshold:` option (2,858 in ET Open 2.9) out of the rules into `event_filter` entries in its config output. et_prep.sh extracts them into `rs/et-snort3/filters.lua`, and run_one.sh loads that file with `--lua "dofile('/out/filters.lua')"`. The first et-snort3 replay ran without them. Its results are kept as `et-snort3-nofilters`, a conversion artifact; for example, sid 2001581 fired 806 times instead of being rate-limited. Use `et-snort3`. |
| `run_one.sh <rs>` | One ruleset on the Thursday pcap. Streams the raw alerts into `alerts.tsv.gz` with `alerts.py`, then deletes the raw alert log. Writes `rules.sha256`. Variants: `<rs>-extany` (EXTERNAL_NET=any), `snort-lab` / `suricata-lab` (our rules with HOME_NET=any EXTERNAL_NET=any). |
| `run_all.sh [rs...]` | One parallel lane per ruleset (default: the four baselines). |
| `build_mmt.sh` | Compiles `mmt-rules/*.xml` into `$CIC_EXP/mmt-run/rules/*.so`. |
| `alerts.py` | Converts raw alerts (Snort 3 json, Snort 2 csv, eve.json, MMT csv) into a per-alert table with UTC epoch times, plus per-sid counts, msgs and a 50-line sample. For MMT it also writes `mmt_events.tsv.gz`: one row per event of every alert (alert row, sid, event key, counter, timestamp as printed, and `tuple_frame`=1 for the event the tuple was read from). |
| `mmt_frames.py [--status FILE] <pcap> <in.csv> <out.csv>` | MMT lane only (#120), run by run_one.sh before alerts.py. Adds to each alert a `_frame` tuple read from the pcap frame its latest event's `counter` names. Guard: every event's timestamp must equal its frame's to the microsecond. `--status` appends one tab-separated line to the run status: `frames_alerts`, `frames_events_ok`, `frames_events_ts_mismatch`, `frames_events_frame_missing`, `frames_alerts_unresolved`, `frames_read`, `frames_layers` (`l4:1013,l3:2`) and `tuple_source=pcap_frame` (or `guard_failed`). Exit 0: all events matched and every alert got a `_frame`; 1: a mismatch, a missing frame or an alert left without a `_frame` (no event with a counter); 2: usage or input error (no status line; run_one.sh writes `tuple_source=guard_failed`). run_one.sh records the exit as `frames_rc=<code>` in the status and, on a non-zero exit, sets rc=97 only if the engine exited 0, so an engine failure keeps its own rc (124: timeout); either way score.py writes an ERROR row. One pcap only: a multi-file run is rejected (merge with mergecap or run each file separately), and so is a pcapng with more than one section. `MMT_FRAMES=0` skips it and the status reads `tuple_source=printed_attributes`. |
| `score.py <rs>`, `score_all.sh` | Flow-level TPR/TNR per label set × attribution, per-attack recall, noisiest SIDs and per-sid counts. See the score.py docstring. |
| `collect.sh` | Copies the aggregates into `evidence/` (runs/<rs>/{counts.tsv,sample.tsv,scores.csv,per_attack.csv,noisy.csv,status,rules.sha256,engine stats}). Fails if a file exceeds 5 MB. |
| `versions.sh` | Writes `evidence/versions.md`: engines, rulesets, dataset checksums, replays. |
| `run_ours.sh` | Our rules: build_mmt + lanes snort, snort-lab, suricata, suricata-lab, mmt, then score_all, collect and versions. Refuses to start until `rulegen/` holds three reports (FORCE=1 overrides). |
| `mac_run_ours.sh` | The single command, run from the Mac: pushes skills/, scripts and the rule dirs, runs run_ours.sh on lg-remote, pulls evidence/ back. |

## Exact commands (as run)

```bash
# dataset (read-only), downloaded through the official CIC form; md5/sha256 checked (versions.md)
#   ~/datasets/cic-ids2017/pcap/Thursday-WorkingHours.pcap, ~/datasets/cic-ids2017/GeneratedLabelledFlows.zip
#   ~/datasets/cic-ids2017-cns2022/CICIDS2017_improved.zip
# Mac -> replay host: the checkout's skills/, evidence/scripts/ and rule dirs (no evidence outputs)
rsync -a --delete --exclude __pycache__ --exclude .snort-cic.sh skills/ lg-remote:experiments/cic-ids2017/repo/skills/
rsync -a --delete examples/2026-12-03-cic-ids2017/evidence/scripts/ \
  lg-remote:experiments/cic-ids2017/repo/examples/2026-12-03-cic-ids2017/evidence/scripts/

ssh lg-remote
cd ~/experiments/cic-ids2017 && . repo/examples/2026-12-03-cic-ids2017/evidence/scripts/env.sh
S=$CIC_BUNDLE/evidence/scripts
python3 -I $S/labels.py build                      # labels/{orig,cns}.tsv.gz, evidence/labels/*.csv
tcpdump -tt -nn -r $CIC_PCAP 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' \
  | awk '{split($3,s,"."); d=$5; sub(/:$/,"",d); split(d,t,"."); print $1, s[1]"."s[2]"."s[3]"."s[4], s[5], t[1]"."t[2]"."t[3]"."t[4], t[5]}' > labels/syn.txt
python3 -I $S/labels.py offsets labels/syn.txt     # evidence/labels/offsets.csv
python3 -I $S/validate_scorer.py                   # VALIDATION PASS
bash $S/et_prep.sh                                 # rulesets + evidence/rulesets/
tmux new -d -s cicbase "bash $S/run_all.sh et-suricata et-snort3 community-snort3 et-snort2"
bash $S/run_one.sh et-suricata-extany              # EXTERNAL_NET=any sensitivity lane
# et-snort3 was replayed again with the event_filter thresholds (filters.lua); the first run is kept as
# out/et-snort3-nofilters (status note) and scored as an artifact row
bash $S/run_one.sh et-snort3
PAR=5 bash $S/score_all.sh && bash $S/collect.sh && bash $S/versions.sh

# back on the Mac: pull the evidence (one way; never push evidence/ outputs)
rsync -a --exclude scripts lg-remote:experiments/cic-ids2017/repo/examples/2026-12-03-cic-ids2017/evidence/ \
  examples/2026-12-03-cic-ids2017/evidence/
```

Our rules, once `rulegen/` holds the three writer reports (one command, from the Mac checkout):

```bash
bash examples/2026-12-03-cic-ids2017/evidence/scripts/mac_run_ours.sh
```

## Scoring (score.py)

- **Flow unit.** Each CSV row is one flow. Original labels: 458,968 rows (456,752 benign, 2,216 malicious), the
  same as Asad et al. Table 2. CNS2022: 362,076 rows.
- **Label sets.** `orig`. `cns`: attempted flows count as benign (primary). `cns-attempted-attack`: attempted flows count as malicious (sensitivity check). `cns-excl-portscan`: the 71,767 portscan flows are left out.
- **strict.** Exact or reversed 5-tuple, with the alert time inside the flow window ±1 s. The original labels
  carry no seconds, so their window is [minute, minute + 60 s + duration].
- **pair.** Every flow on the same unordered host pair whose window overlaps the alert time ±60 s.
- **pair-anytime.** Every flow on the same host pair, at any time: TII's pair. Asad et al. do not state their
  alert-to-flow mapping (`../labels/asad_method_notes.txt`), so this loosest reading brackets it.
- **Scorer ceilings** (oracle, `../labels/scorer_validation.csv`). A perfect alert set reaches TPR 1 and orig-strict
  TNR 0.99636 (1,661 benign rows share a 5-tuple and window with malicious rows). On CNS-strict it reaches TNR 0.99924.
- **What counts.** Only gid-1 alerts are scored. Snort preprocessor/decoder events are counted, not scored. Every
  engine must read 9,322,025 packets (`packets_ok`). MMT counts messages, so its row reads n/a.

## Not committed

The pcap, the label CSVs, the normalised label tables, `alerts.tsv.gz`, `mmt_events.tsv.gz`, `tuples.tsv` and the engines' raw alert logs
stay on the replay host under `~/experiments/cic-ids2017/`. The 50-line `sample.tsv` per run is committed.
