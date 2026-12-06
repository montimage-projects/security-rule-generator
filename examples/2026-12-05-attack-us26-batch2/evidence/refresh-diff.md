# Re-evaluation diff: 2026-12-05 vs 2026-12-06 (revised rules)

This compares the evaluation re-run on 2026-12-06 with the 2026-12-05 run. The procedure, engines, images, settings and checksum mode (none) were the same; `versions.md` and `scripts/README.md` describe them. The rules changed between the runs:

- MMT 361 and 362 rev 2;
- Snort 1091306 rev 2, with helper 1091308 removed;
- Suricata 1092371 rev 2, with helper 1092373 removed.

The cross-fire also gained the 28 real-protocol traces of `lab/shared/`.

Suricata counts vary from run to run: there are 20 worker threads, and the `detection_filter` counts depend on packet scheduling. To separate this from the rule changes, a **control run** (`scripts/ctl.sh`) replayed the **2026-12-05 `suricata.rules`** again on 2026-12-06 over the FP subset and the 6 dataset pcaps. Any change that also shows up between the 2026-12-05 run and the control run is run-to-run variance, not a rule effect.

## Rules loaded

| engine | 2026-12-05 | 2026-12-06 | why |
|---|---|---|---|
| Snort 3.7.3.0 | 54 | **53** | helper 1091308 removed (lint 272 = 219 + 53, flowbits ok) |
| Suricata 7.0.17 | 61 | **60** | helper 1092373 removed (60 loaded, 0 failed) |
| MMT-Security 1.2.20 | 40 | 40 | 361 and 362 revised; 40/40 compile with -Werror |

## Cross-fire (lab traces, checksum mode none)

| engine | traces (replays rc=0) | hits same / related / cross | hits on benign traces (alerts) |
|---|---|---|---|
| Snort | 293 → 321 (all rc=0) | 125 / 19 / 1 → **136** / 19 / 1 | 4 (29) → 4 (29) |
| Suricata | 293 → 321 (all rc=0) | 154 / 55 / 12 → **165** / 55 / 12 | 13 (1,358) → 13 (1,358) |
| MMT | 293 → 321 (all rc=0) | 122 / 40 / 8 → **135** / 40 / 8 | 10 (19) → 10 (19) |

- **Benign traces:** no new hit.
  - The same 27 (sid, benign trace) pairs fire as before, with the same counts.
  - The 12 new benign traces give 0 on all three engines: `forced-auth/benign`, `forced-auth/wan-benign`, `loic/benign`, `samba-ad/benign` and the 8 `benign-noise` scenarios.
- **The 293 earlier traces:** packet counts are identical. Every alert-count change is listed here:
  - **MMT 361 rev 2:** more alerts on the 6 TSTS attack traces it already fired on.
    - 2 → 4 on `mmt/G3/361.session_enum.attack` and `snort/G3/1091305…/attack-lsm`;
    - 1 → 2 on `attack-legacy`, `attack-legacy-sealed`, and suricata G3 `t1033-qwinsta` `attack-legacy` / `attack-lsm`.
    - No new trace and no benign trace.
  - **MMT 362 rev 2:** newly fires on the real impacket 0.12.0 captures of the Snort G3 lab `1091335.ntlm_static_challenge`: `attack-smb2` 0 → 2 and `attack-smb1` 0 → 1. Before, it had 0 on every lab trace except its own crafted one.
  - **Snort 1091306 rev 2 / 1091308 removed:** no change on any of the 293 traces.
  - **Suricata 1092371 rev 2 / 1092373 removed:** no change on any of the 293 traces.
  - **Suricata, unchanged `detection_filter` rules (run-to-run variance):** all on attack traces, and the class counts do not change.
    - 1092107/1092108/1092113 on `snort/G1/http-dos/slowhttptest`: 13/11/1 → 77/77/71;
    - 1092107/1092108 on two pilot port-scan traces: 908 → 823 and 787 → 740;
    - 1092115/1092116 on pilot `dvwa_sqli/attack`: 81 → 95.
- **The 28 new traces:** every targeted rule fires on its real-protocol attack trace. Per engine:
  - **Snort:** 1091301 dcsync 1; 1091310 psexec 3; 1091311 psexec 2; 1091306 qwinsta 1; 1091340 trust-discovery 1; 1091335 on fixed-challenge, fixed-challenge-smb1, wan-stock, wan-fixed and wan-fixed-smb1, 1 each; 1091102 loic/udp 197.
  - **Suricata:** 1092360 dcsync 1; 1092350 psexec 2; 1092351 psexec 3; 1092371 qwinsta 1; 1092390 trust-discovery 1; 1092380 on wan-stock, wan-fixed and wan-random, 1 each; 1092381 wan-fixed-smb1 1; 1092102 and 1092103 loic/udp 200 each.
  - **MMT:** 360 dcsync 1; 368 psexec 3; 369 psexec 2; 361 qwinsta 1; 367 trust-discovery 1; 362 on the same five forced-auth traces as Snort 1091335, 1 each; 321 loic/udp 200.
  - **Never fire:** the original forced-auth traces carry no RFC 1918 address, so Suricata 1092380/1092381 cannot fire on them. Every engine is silent on dcsync-nopriv, share-removal and loic tcp/http.
- **MMT dropped reports** (`input.max_message_size` 32824): the same 13 lab traces and 2 dataset pcaps as before, plus `shared/samba-ad/dcsync` (2 reports). That trace still alerts (360 = 1).

## False positives, CSE-CIC-IDS2018 benign subset (204 pcaps; 4,259,831 one-way / 2,230,228 two-way flows)

| ruleset | FP flows | FPR (one-way) | FP flows bi / FPR bi | raw alerts | distinct sids |
|---|---|---|---|---|---|
| Snort, 2026-12-05 | 711 | 0.00016691 | 711 / 0.00031880 | 2,712 | 2 |
| Snort, 2026-12-06 | 711 | 0.00016691 | 711 / 0.00031880 | 2,712 | 2 |
| Suricata, 2026-12-05 | 40,740 | 0.00956376 | 40,688 / 0.01824387 | 50,706 | 11 |
| Suricata, 2026-12-06 | **39,522** | **0.00927783** | 39,444 / 0.01768608 | **48,748** | **13** |
| Suricata, control (old rules, re-run 2026-12-06) | 39,601 | 0.00929638 | – | 48,267 | 11 |
| MMT, 2026-12-05 | 71 | 0.00001667 | 70 / 0.00003139 | 430 | 5 |
| MMT, 2026-12-06 | 71 | 0.00001667 | 70 / 0.00003139 | 430 | 5 |

- **Snort and MMT:** identical, down to the per-sid counts. The revised and removed rules never fired on the subset. MMT's dropped reports are the same (102,914), and the 262144 sensitivity run again gives the headline counts.
- **Suricata:** the drop of 1,218 flows and 1,958 alerts is **run-to-run variance, not a rule effect**.
  - The control run with the unchanged 2026-12-05 rules also gives 39,601 flows and 48,267 alerts.
  - Every sid that moved is an unchanged `detection_filter` rule, apart from a ±1-2 change on the stream-based MS17-010 sids.
  - The revised 1092371 and the removed helper 1092373 fire 0 in all three runs.
- **Per-sid FP changes** (FP alerts / FP flows):

| sid | 2026-12-05 | 2026-12-06 | control | note |
|---|---|---|---|---|
| suricata 1092342 | 17,744 / 16,996 | 17,745 / 16,997 | 17,745 / 16,997 | stream variance (±1) |
| suricata 1092341 | 16,201 / 16,094 | 16,201 / 16,094 | 16,199 / 16,092 | stream variance (±2) |
| suricata 1092108 | 4,905 / 2,763 | 3,898 / 1,998 | 3,666 / 1,988 | detection_filter by_dst 100/2 s |
| suricata 1092107 | 4,797 / 2,718 | 3,785 / 1,937 | 3,546 / 1,921 | detection_filter by_dst 100/2 s |
| suricata 1092104 | 3,854 / 3,851 | 3,545 / 3,542 | 3,703 / 3,698 | detection_filter by_dst 100/2 s |
| suricata 1092106 | 712 / 4 | 1,021 / 5 | 880 / 2 | detection_filter by_dst 100/2 s |
| suricata 1092101 | 143 / 143 | 163 / 163 | 181 / 181 | detection_filter by_dst 150/2 s |
| suricata 1092113 | 9 / 8 | 33 / 21 | 6 / 4 | detection_filter by_dst 100/2 s |
| suricata 1092222 | 0 / 0 | **8 / 8** | 0 / 0 | new in this run only: detection_filter by_dst 30/10 s; HTTP 404s from an internal server, private->private |
| suricata 1092223 | 0 / 0 | **8 / 8** | 0 / 0 | same alerts as 1092222 |
| suricata 1092203, 1092340, 1092207 | 1,893 / 230; 447 / 435; 1 / 1 | unchanged | unchanged | |
| snort 1091203, 1091315; mmt 341, 320, 332, 345, 350 | | unchanged | | |
| suricata 1092382 | not in the rules | **0 / 0** | not in the rules | added after this re-evaluation (fixed NTLM server challenge, T1187); replayed alone with the same scripts: 0 alerts on the 204 benign captures and on the 6 dataset pcaps, cross-fire 8 traces, all forced-auth attacks (`rulegen/suricata-refresh.md`, *Added rule 1092382*) |

## The 6 published dataset pcaps (pilot harness; cross-capture check)

- **Detection:** unchanged for every engine.
  - Snort detects 0/6 pcaps.
  - MMT detects 1/6 (T1210-HTTP: 125 alerts, strict P recall 0.473077, identical).
  - Suricata detects 3/6 (T1210-HTTP, T1498.001-HTTP, T1498.001-TCP).
- **Snort and MMT:** `per_sid.csv`, `detection.csv` and `scores.csv` rows are identical. The MMT 262144 re-run counts are identical too.
- **Suricata:** only alert counts and strict P recall moved, all on unchanged `detection_filter` sids (1092302, 1092107/108/113/115/116). The control run (old rules) moves the same way:

| capture | 2026-12-05 alerts / P recall strict | 2026-12-06 | control (old rules) |
|---|---|---|---|
| T1210-Exploitation_of_Remote_Services-HTTP | 6,080 / 0.846154 | 6,005 / 0.880769 | 5,909 / 0.826923 |
| T1498.001-Network_Denial_of_Service-HTTP | 242,474 / 0.424453 | 232,952 / 0.403901 | 228,787 / 0.406321 |
| T1498.001-Network_Denial_of_Service-TCP | 2,615,600 / 0.903863 | 2,665,628 / 0.904146 | 2,620,444 / 0.902682 |

Pair recall stays 1.000000 on all three. On the other three pcaps, no ruleset has any alert in either run.

## Bottom line

The rule revisions change only the lab results they target:

- MMT 361 fires more on its TSTS traces.
- MMT 362 now fires on the real impacket captures, including the stock AA x8 server.
- Snort 1091306 and Suricata 1092371 fire on the real `samba-ad/qwinsta` trace.

They add no false positive on any lab benign trace, the CIC-IDS2018 benign subset or the 6 dataset pcaps. Every other difference from 2026-12-05 is Suricata run-to-run variance on `detection_filter` rules, as large as the variance between two runs of the same rules.

`report.md` quotes the 2026-12-06 numbers (summary table, sections 5–7).
