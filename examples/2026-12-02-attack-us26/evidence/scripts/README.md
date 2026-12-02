# Harness: ATT&CK NetworkEnterprise-US26 pilot (6 CIC2018-derived pcaps)

Everything here runs on the Linux replay host (lg-remote), never on macOS. Paths come from
`env.sh` (ATT_DATA, ATT_EXP, ATT_REPO, ATT_BUNDLE, MMT_SEC, MMT_DPI_LIB, SNORT2_IMAGE).

| Script | What it does |
|---|---|
| `env.sh` | Paths and the Snort 2 image name; override any variable in the environment. |
| `snort2.Dockerfile` | Snort 2.9.20 image (Ubuntu 24.04 package). Build: `docker build -t attack-us26/snort2:2.9 -f snort2.Dockerfile .` |
| `flows.py` | Loads one flow CSV robustly and pairs both directions (see its docstring). Run on its own, it prints per-CSV parse stats. |
| `captures.py`, `prep.sh` | Write `captures.tsv` (one row per available pcap) and `flows_profile.tsv` (all 110 CSVs). |
| `et_prep.sh` | Downloads ET Open (Snort 2.9 and Suricata 7.0.17) and builds et2-default, et2-max and et-suricata, the Snort 2 config, the sid-to-file maps and `evidence/et-open/`. |
| `run_one.sh` | One ruleset on one pcap: replay, stream to `alerts.tsv.gz` with `alerts.py`, then delete the raw log. |
| `run_all.sh` | Every pcap × the given rulesets, one lane per ruleset, PAR pcaps at a time. |
| `build_mmt.sh` | Compiles `mmt-rules/*.xml` into `$ATT_EXP/mmt-run/rules/*.so`, which the `mmt` ruleset loads. |
| `alerts.py` | Turns raw alerts (Snort 3 json, Snort 2 csv, eve.json, MMT csv) into a per-alert table with UTC epoch times. |
| `score.py`, `score_all.sh` | Detection and P-flow recall (strict and pair) per (ruleset, pcap), plus per-sid `counts.tsv`. |
| `table4.py` | Compares detection with the paper's Table 4 cells for the pilot's techniques. |
| `collect.sh` | Copies the committable outputs into the bundle and refuses to finish if an address appears in them. |
| `fp_run.sh` | Every ruleset on every capture of the CSE-CIC-IDS2018 benign subset (`../fp-subset/`), through the unchanged `run_one.sh` with ATT_EXP at `$ATT_EXP/fp`; records the rule hashes before and checks them after; resumable (`FORCE=1`, `FP_ONLY=<regex>`). |
| `fp_score.py` | FP flows, FPR (one-way and two-way), FTTAR and GM per ruleset from the FP alerts, the subset's packet tables and `detection.csv`; writes `evidence/fp/{summary,per_sid,denominators}.csv` (see `../fp/README.md`). |

## Exact commands (as run for the bundle)

```bash
ssh lg-remote
cd ~/workspace/montimage-projects/security-rule-generator-attack-us26/examples/2026-12-02-attack-us26/evidence/scripts
. ./env.sh
# dataset: NetworkEnterprise-US26.tar.gz unpacked in ~/datasets/attack-us26/ (only attacks/pcaps/cic2018/ has pcaps)
bash prep.sh                       # captures.tsv, flows_profile.tsv
bash et_prep.sh                    # ET Open baselines, Snort 2 conf, load tests -> evidence/et-open/
tmux new -d -s att-base "PAR=2 bash run_all.sh et2-default et2-max et-suricata"
# our rules, once evidence/replay/{snort,suricata}.rules and mmt-rules/*.xml exist:
bash build_mmt.sh
tmux new -d -s att-ours "PAR=2 bash run_all.sh snort suricata mmt"
bash score_all.sh                  # -> $ATT_EXP/{detection,scores}.csv, out/<rs>/<pcap>/counts.tsv
python3 -I table4.py "$ATT_EXP/detection.csv" > "$ATT_BUNDLE/evidence/table4_compare.csv"
bash collect.sh                    # -> evidence/{captures.tsv,detection.csv,scores.csv,runs/<rs>/<pcap>/{counts.tsv,status}}
```

## Engines

- Snort 3.7.3.0: `skills/snort-rule-generator/scripts/snort.sh`, through a copy (`.snort-att.sh`) that adds `-y -U` so alert times carry the year and are UTC.
- Suricata 7.0.17: `skills/suricata-rule-generator/scripts/suricata.sh`.
- MMT-Security 1.2.20 (a78a4fd) with MMT-DPI 1.10.3: `mmt_sec_standalone -t <pcap> -f <dir>/`.
- Snort 2.9.20: `attack-us26/snort2:2.9`, run with `-k none -y -U` and the stock Debian snort.conf, adapted by et_prep.sh.

All four engines read the pcapng files directly; no pcap conversion was needed (smoke test on
T1190-Exploit_Public-Facing_Application-HTTP1: 527/527 packets each).

## Rulesets

| Name | Engine | Rules |
|---|---|---|
| et2-default | Snort 2.9.20 | ET Open for Snort 2.9 (version 11346), 52,996 enabled rules as shipped. Stands in for the paper's RS2 (36,658 rules, Apr 2026). |
| et2-max | Snort 2.9.20 | et2-default plus every commented `#alert` rule in every file: 71,918 loaded, 1 rejected (`et-open/et2-max.disabled.tsv`). Stands in for RS5 (64,762 rules). |
| et2-max-nodeleted | (derived) | et2-max without `emerging-deleted.rules` (69,012 rules). Not replayed: score.py filters the et2-max alerts. |
| et-suricata | Suricata 7.0.17 | ET Open for Suricata 7.0.17 (version 11346), 53,116 enabled rules. Secondary baseline. |
| snort / suricata / mmt | Snort 3 / Suricata 7 / MMT | Our rules from `evidence/replay/snort.rules`, `evidence/replay/suricata.rules` (one concatenated file per engine, as in Kitsune) and `mmt-rules/*.xml`. If a rules file is missing, the run writes `rc=missing-rules` and score.py marks the row ERROR, not "not detected". |

## Scoring rules (score.py)

- **detected** means at least one gid-1 alert on the pcap. No Snort preprocessor or decoder event (gid != 1) fired in the baseline runs, so this equals the paper's "any alert" unit.
- **strict**: same 5-tuple in either direction, and the alert time within the flow's [start−1 s, finish+1 s]. 5-tuples are reused in the floods. A fallback picks the nearest flow within 60 s; it fired for 0 alerts.
- **pair**: the same unordered host pair, with no time limit. This is degenerate on the floods (10 attacker hosts, one victim), so quote strict there.
- **Flows**: both directions are paired by flows.py, and recall is counted over pairs. ICMP is matched on host pair + time window, because alerts carry no ICMP id.

## Dataset findings (affect scoring; keep for report.md)

- The two T1498.001 flood CSVs have no Type on any row. Every flow there is one of 10 attacker hosts ↔ victim:80, so all flows count as P (`label_rule=typeless->P` in captures.tsv). T1046-Network_Service_Discovery2 and T1595.002 are type-less too (outside the pilot).
- The TCP-flood CSV holds 659,764 flow pairs, but the pcap has about 1.07M HTTP sessions: et2-max sid 2009219 fires once per session, 1,074,363 times. Attack_pcaps.csv lists #Flows 1,074,379. As a result, about 39% of et2-max's TCP-flood alerts are off-flow (882,966 of 2,283,995 in detection.csv; their 5-tuples sit in the CSV only at other times). #Attack_flows = 524,287 = 2^19−1 looks truncated.
- Attack_pcaps.csv counts do not match the CSVs: T1190 lists 77/76 against 50 P pairs, T1203 116/112 against 116, T1210 260/236 against 260, and T1046_1 2/2 against 1 P + 1 C.
- The ET sids that fire suggest content that differs from the descriptions (an inference from signatures):
  - T1203 ("Botnet, Ares") is detected only by "Script tag in URI XSS" (2009714).
  - T1210 ("Web application attack") is detected by "Login Credentials Possibly Passed in POST Data" (2009004), which points to web brute force.
  - The "TCP flood, LOIC" pcap fires the HOIC rule 2014153.
- Some ICMP IDs are composite hex strings (`0x..._0x..._0x0001`) and are kept as opaque keys.
- `emerging-deleted.rules` holds stubs whose content matches were stripped. 2009219 and 2009954 match any `HTTP/1.x 200` response, which is why et2-max reaches about 100% strict recall on the floods; et2-max-nodeleted shows the effect.
- Snort 2 alert_csv rotates at 128 MB (`alert.csv.<time>`). run_one.sh parses every piece.

## What is committed and what is not (CC BY-NC-ND 4.0)

Committed: scripts, rule-set provenance, captures.tsv (no addresses), flows_profile.tsv,
detection.csv, scores.csv, table4_compare.csv, and runs/<ruleset>/<pcap>/{counts.tsv,status}
(per-sid counts only). These stay on the replay host: pcaps, flow CSVs, alerts.tsv.gz,
tuples.tsv, engine logs and alert samples.
