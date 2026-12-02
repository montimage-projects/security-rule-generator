# False positives on benign traffic: FPR, FTTAR and GM (issue #91)

Every ruleset of the pilot was replayed over the CSE-CIC-IDS2018 benign subset described in
`../fp-subset/README.md`: Wednesday 14-02-2018, 204 per-host captures, 40,637,634 packets, 19.6 GiB.
Every alert on it counts as a false positive, as in Muñoz-Calle et al. (*Computers & Security* 172,
2027, 105189, Table 5). The FP figures were then combined with the attack side (`../detection.csv`, 6 pilot
pcaps) to give FTTAR and GM. The attack-side inputs used are copied in `tp_inputs.csv`.

**These are subset figures and do not compare directly with the paper.** FP comes from 1/18.47 of the
paper's 78,694,206 benign flows (one weekday, department hosts only). TP comes from 6 of the 110
techniques. FPR is a rate, so it is the most comparable number here. FTTAR is shown as measured and also
extrapolated linearly to the paper's benign volume.

## Results

All 1,224 replays (6 rulesets × 204 captures) ended with rc=0. et2-max-nodeleted is derived from the
et2-max alerts, as on the attack side. The rule files hashed before and after the run were identical, and they
match the files the attack run (`att-ours`, started 21:28:37) used.

| Ruleset | Raw FP alerts | Distinct SIDs | FP flows | FPR (one-way) | FPR (two-way) | TPR (6 pcaps) | TP alerts flow / raw | FTTAR flow | FTTAR raw | GM | FP flows at paper scale | FTTAR raw at paper scale |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| snort (ours) | 412,631 | 3 | 47,730 | 0.01120 | 0.02140 | 3/6 | 5,674 / 5,674 | 72.72 | 72.72 | 0.7031 | 881,743 | 1,343 |
| suricata (ours) | 3,758 | 1 | 1,768 | 0.000415 | 0.000793 | 3/6 | 11,571 / 11,571 | 0.3248 | 0.3248 | 0.7070 | 32,661 | 6.00 |
| mmt (ours) | 3 | 2 | 3 | 0.0000007 | 0.0000013 | 3/6 | 5,669 / 5,669 | 0.00053 | 0.00053 | 0.7071 | 55 | 0.0098 |
| et2-default | 655,827 | 74 | 575,223 | 0.1350 | 0.2431 | 5/6 | 5,939 / 6,146 | 110.4 | 106.7 | 0.8490 | 10,626,412 | 1,971 |
| et2-max | 3,200,001 | 189 | 1,603,577 | 0.3764 | 0.5191 | 6/6 | 2,334,298 / 3,217,269 | 1.371 | 0.9946 | 0.7897 | 29,623,762 | 18.37 |
| et2-max-nodeleted | 2,573,083 | 163 | 1,566,731 | 0.3678 | 0.5029 | 6/6 | 93,860 / 147,600 | 27.41 | 17.43 | 0.7951 | 28,943,085 | 322.0 |
| et-suricata | 1,169,323 | 75 | 612,063 | 0.1437 | 0.2595 | 5/6 | 5,934 / 6,136 | 197.1 | 190.6 | 0.8447 | 11,306,977 | 3,520 |

Full columns are in `summary.csv`. Its engine column contains "Snort 3.7.3.0", a version string that
matches a dotted-quad address regex; it is not an address. Per-sid counts (alerts, FP flows, captures, repaired vs clean DESKTOP,
alerts with both addresses private, ET file) are in `per_sid.csv`. `denominators.csv` has the flow
counts recomputed from the packet tables.

Reading the table:

- **Our three rulesets have FPRs 12× (Snort 3), 325× (Suricata) and ~190,000× (MMT) lower than ET Open's
  default sets**, but they detect 3 of the 6 pilot pcaps where ET detects 5–6. So their GM (≈0.70) is held
  down by TPR, not by FPR. ET's GM (0.79–0.85) is held down by FPR.
- For Snort 3 and MMT our TP alert counts are dominated by T1203 (5,505 of 5,674 and 5,505 of 5,669). For Suricata they split between T1210 (6,027 from 1092033) and T1203 (5,505).
  The T1203 alerts come from the XSS rules (report.md, section 5). FTTAR therefore says more about which pcaps
  are in the pilot than about the ruleset.
- et2-max's low FTTAR (1.37) is not a sign of precision. Its TP side is inflated by the content-stripped stubs
  of `emerging-deleted.rules` that fire on every HTTP 200 in the floods (`../scripts/README.md`). Without
  them (et2-max-nodeleted), FTTAR rises to 27.4.

## Noisiest SIDs on benign traffic

| Ruleset | SID | FP alerts | FP flows | Why it fires on benign traffic (checked with tshark on sample tuples; samples stay on the replay host) |
|---|---|---:|---:|---|
| snort | 1091053 non-HTTP data to a web port (T1498.001) | 411,438 | 47,254 | Windows **TCP keep-alive probes**: 1-byte segments (0x00) sent every 10 s on idle HTTP connections to port 80. They are not TLS and do not start with a method, and `detection_filter` 5/10 s per source is reached by the browsers' many idle connections. Fires in 188 of 204 captures. Fix: require `dsize:>1` or skip keep-alives. |
| snort | 1091001 closed-port RST burst (T1046) | 1,191 | 476 | An internal client retrying HTTPS to a remote :443 that answers every SYN with RST/ACK (refused or blocked service). |
| suricata | 1092002 closed-port RST/ACK burst (T1046) | 3,758 | 1,768 | Same pattern as snort 1091001: repeated SYN → RST/ACK on :443 retries. 96 captures. |
| mmt | 269 HTTP SQL injection; 276 LOIC HTTP flood | 2; 1 | 2; 1 | Too few to characterise: two client connections to :80, and one alert from a public web server. |
| et2-default / et-suricata | 2001330 RDP – Response To External Host | 468,693 / 910,848 | 436,111 | The EC2 hosts answer RDP from the Internet: all alerts are private → public, so this is not an artefact of `EXTERNAL_NET=any`. They are inbound RDP sessions from Internet hosts to the exposed EC2 machines, which the dataset labels benign. |
| et2-default / et-suricata | 2102466, 2102465 SMB IPC$ share access; 2025649, 2025992 ETERNALBLUE probe | 49,407, 47,933; 16,090, 16,090 | ~49k, ~48k, ~16k | Public sources hitting :445: Internet SMB/MS17-010 scanning in Feb 2018. These are real hostile probes, labelled benign. |
| et2-default / et-suricata | 2012709 MS RDP Administrator Login Request | 31,445 / 62,872 | 31,216 | Inbound RDP logins from the Internet to :3389. |
| et-suricata | 2028369 JA3 "Fake Firefox Font Update" | 36,326 | 36,326 | A JA3 hash that ordinary internal clients also produce on outbound :443. |
| et2-max | 2002749 Unallocated IP Space (Bogon) | 633,791 | 606,146 | An outdated bogon list matches allocated Internet addresses (mostly :3389, :445 and :23 scanners). Disabled by default. |
| et2-max | 2001329, 2101447, 2101448 RDP connection request | 460,264 each | 437,389 | Every inbound RDP connection. These are policy rules, disabled by default. |
| et2-max | 2100254 DNS response TTL 1 min, no authority | 138,789 | 124,602 | Ordinary answers from the VPC resolver (all private ↔ private). |
| et2-max | 2007670 (deleted) Likely Binary in HTTP | 106,632 | 67,123 | A stub that fires on binary HTTP downloads. |

Most of ET's FP volume is real Internet background attack traffic against the exposed hosts (RDP, SMB,
SIP scans), not a benign misclassification. The paper counts it as FP too, so it stays in the numbers.

## How alerts are mapped to flows

- **Flow key**: one-way (proto, src, dst, sport, dport). ICMP uses (1, src, dst, type, id). This is the key
  of `../fp-subset/prepare_fp.sh`, whose distinct count is the denominator. `fp_score.py` recounts it from
  the packet tables: **4,259,831** one-way and **2,230,228** two-way. Both equal the fp-subset README
  figures, and no key spans two captures, so the per-capture sums are exact.
- TCP/UDP alerts with both ports use their own 5-tuple. All of them were found in their capture's packet
  table, except 15 et2-max alerts (14 in nodeleted).
- **ICMP alerts and alerts without ports** (alerts.py drops ICMP type/id, and MMT reports only carry the
  attributes their rule uses) are mapped to the packet of the same capture with the same src → dst nearest
  the alert time, within 1 ms and of the same protocol, and take that packet's key:
  et2-default 10,068, et2-max 27,652, et-suricata 10,262, mmt 1. None failed.
- Unmapped alerts (15 above) stay raw FP alerts, are not flow-correlated, and count as one FP flow per
  distinct tuple.
- **FP alerts (flow-correlated)** are gid-1 alerts mapped to a benign flow key; FTTAR(flow) uses these.
  **Raw FP alerts** are all gid-1 alerts. No event with gid ≠ 1 appeared in any run, but the configurations,
  which are the same as on the attack side, do not emit them: Snort 2 loads no preprocessor or decoder rules,
  and Suricata decoder events are not alert events.
- TP comes from score.py's detection.csv on the replay host, as of 2026-12-02 21:30 UTC, after the `att-ours` run. The rows used are copied in `tp_inputs.csv`: tp_alerts_flow = alerts_on_P (gid-1 alerts strictly
  attributed to a Type-P flow), tp_alerts_raw = alerts_gid1, summed over the 6 pilot pcaps. TPR = pcaps
  detected / 6, the paper's per-incident unit. GM = sqrt(TPR × (1 − FPR one-way)).
- Paper scale: FP flows × 78,694,206 / 4,259,831 (= FPR × 78,694,206), and FTTAR(raw) with the raw FP
  alerts scaled by the same factor, 18.47. This assumes the other nine days and the server hosts behave like
  this subset, and the TP side still covers 6 techniques, not 110.

## The 28 repaired DESKTOP captures

pcapfix repaired 28 of the 38 DESKTOP-AN3U28N captures (`../fp-subset/README.md`), and it may have altered
payload bytes. Checks:

- Looking for decoder events (bad length, truncated header) proves nothing here, because these
  configurations do not emit them (see above). The real check compares alerts per capture on the 28 repaired
  files with the 10 clean DESKTOP files of the same host image:

  | Ruleset | Repaired (28 files), alerts/file | Clean DESKTOP (10 files), alerts/file |
  |---|---:|---:|
  | snort | 3,036 | 3,183 |
  | suricata | 0.7 | 0.3 |
  | et2-default | 3,969 | 2,908 |
  | et-suricata | 7,023 | 4,653 |

  Our Snort sid 1091053, a payload rule, is flat (3,036 vs 3,183 per file), which argues against a repair
  artefact. The ET gap (about +1,060 per file for et2-default) comes entirely from 2001330
  (inbound RDP: 3,005 vs 1,731 per file; et-suricata 5,864 vs 3,346). The SMB/ETERNALBLUE SIDs are lower on
  the repaired files (2102466: 227 vs 285). The noisy SIDs are the same in both groups (`per_sid.csv`:
  alerts_on_repaired, alerts_on_clean_desktop).
- Without the 28 files (numerator and denominator, 3,573,545 one-way flows left), FPR changes by less than
  5% for Snort 3 and the ET sets: snort 0.01066, et2-default 0.1345, et2-max 0.3734,
  et2-max-nodeleted 0.3648, et-suricata 0.1436. Suricata (0.000491, +18%) and MMT (0.00000056, −20%)
  rest on too few flows (1,768 and 3) for the change to mean much. See `summary.csv`, *_excl_repaired*.

## Problems and caveats

- **MMT drops oversized reports.** In 70 of 204 captures, mmt_sec_standalone logged
  `Report … for 354.4098 is too big (… must increase "input.max_message_size")`, 569 times in total.
  354.4098 is `tcp.p_payload` (PROTO_TCP 354, PROTO_PAYLOAD 4098): TCP payloads over ~32 KB are not passed
  to the payload rules (269–278). On the capture with the most drops (19), tshark finds 20 segments over
  32,000 bytes, all TLS on :443 (offloaded segments). Those would not match our HTTP payload rules anyway, so the
  loss probably matters little. This never
  happened on the 6 attack pcaps. MMT's FP count is therefore a lower bound for those rules. The limit is
  `input.max_message_size` (32,824) in the build's `mmt-security.conf`; mmt_sec_standalone has no
  command-line option for it. Raising it means a modified copy of the configuration and a new MMT run.
- MMT's packet count comes from "messages received" in its log, because run_one.sh records `analyzed=?`.
- The subset has no server-room hosts, while our web rules target servers. Their FPR here is probably a
  lower bound (`../fp-subset/README.md`, Caveats).
- Two-way FPR (direction-normalised keys / 2,230,228) is given for reference only. The one-way figure is the
  headline, because the alerts are keyed one-way.

## Reproduce (on lg-remote; never on macOS)

```bash
cd ~/workspace/montimage-projects/security-rule-generator-attack-us26/examples/2026-12-02-attack-us26/evidence/scripts
. ./env.sh
# needs: the benign subset (../fp-subset/README.md) incl. its packet tables in wed-14-02/work/,
#        et_prep.sh and build_mmt.sh done, and score_all.sh run for the attack side (detection.csv)
tmux new -d -s att-fp "PAR=6 bash fp_run.sh"     # 1,224 replays, ~60 min with 6 engine processes
python3 -I fp_score.py                            # -> evidence/fp/{summary,per_sid,denominators}.csv
# tp_inputs.csv: the capture,ruleset,rc,detected,alerts_gid1,alerts_on_P columns of $ATT_EXP/detection.csv
```

- `fp_run.sh` runs every (ruleset, capture) pair through the unchanged `run_one.sh`, with ATT_EXP pointed at
  `$ATT_EXP/fp`. Its `et/`, `et2/` and `mmt-run/` are symlinks to the attack run's, so the rules,
  configs and engines are identical. Each raw log is streamed into `alerts.tsv.gz` and deleted. The
  script records the rule hashes in `$ATT_EXP/fp/rules.sha256` and checks them again at the end. It
  resumes: finished jobs are skipped unless `FORCE=1`. `FP_ONLY=<regex>` runs a subset.
- `fp_score.py` reads every packet table once (about 1.5 min). It writes the committed CSVs here and
  `$ATT_EXP/fp/per_capture.tsv`, which has capture names and so stays on the host.

Not committed (they contain addresses): `alerts.tsv.gz`, `tuples.tsv`, engine logs, `per_capture.tsv`
and the tshark samples.
