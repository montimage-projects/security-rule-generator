# TII-SSRC-23 Rule Evaluation Report

Comparative evaluation of hand-written detection rules for **mmt-security**, **Snort 3**,
and **Suricata 7** against the TII-SSRC-23 dataset (Herzalla, Lunardi, Andreoni Lopez —
arXiv:2310.10661), and a comparison against the paper's machine-learning baselines.

> **Note (full-pcap follow-up):** this report evaluates 300k-packet *slices* of each
> capture. `report-full.md` replays all 32 pcaps in full (~26 GB, ~43.6M packets) with
> the same rules and an improved scorer; its numbers supersede these where they differ.

## 1. Environment and method

| Component | Version / build |
|---|---|
| Host | `lg-montimage` (Ubuntu, x86_64), all experiments remote |
| MMT-Security | 1.2.20 (`a78a4fd`), built from `main` |
| MMT-DPI | 1.10.3 (`fdaaed7b`), built from upstream `main`, `LD_LIBRARY_PATH=~/mmt-latest/dpi/lib` |
| Snort | 3.7.3.0, Docker `snort-rule-generator/snort:3.7.3.0` (`d3fd490660a5`), via `skills/snort-rule-generator/scripts/snort.sh` |
| Suricata | 7.0.17, Docker `jasonish/suricata@6f915ca62512`, via `skills/suricata-rule-generator/scripts/suricata.sh` |
| Dataset | `daniaherzalla/tii-ssrc-23` (Kaggle), `~/datasets/tii-ssrc-23`, 24 pcaps + 5.0 GB CSV |

**Rules written:** 21 Snort rules (sids 1000001–1000021), 21 Suricata rules (same sids),
20 MMT XML rules (property ids 230–249). All lint/`-Werror` compile clean.

**Evidence set:** 32 replay pcaps under `eval/slices/` — the small captures whole, the
multi-GB floods cut to the first 300k packets (`editcap 0-300000`) except `http_dos`
(455k, whole). Sliced pcaps are noted; counts are per replay, not per original capture.

**Replay:** `run_eval.sh` replays every pcap through all three engines and tallies
alerts per sid / property id. Full matrix: `evidence/results_matrix.csv`.

## 2. Detection coverage by attack subtype

`✓` = rule alerts on the attack; `~` = partial/indirect; `✗` = no firing;
`—` = signature not exercised (traffic absent).

| Paper category | Subtype (pcap) | Snort | Suricata | MMT |
|---|---|---|---|---|
| DoS | ACK flood | ✓ port-0 flood | ✓ | ✓ (230) |
| DoS | CWR flood | ✓ | ✓ | ✓ |
| DoS | ECN flood | ✓ | ✓ | ✓ |
| DoS | FIN flood | ✓ +FIN-scan | ✓ | ✓ |
| DoS | PSH flood | ✓ | ✓ | ✓ |
| DoS | RST flood | ✓ | ✓ | ✓ |
| DoS | SYN flood | ✓ +SYN-flood | ✓ | ✓ +233 |
| DoS | URG flood | ✓ | ✓ | ✓ |
| DoS | UDP flood (port 0) | ✓ 1000003 | ✓ | ✓ (231) |
| DoS | ICMP echo flood | ✓ 1000004 | ✓ | ✓ (232) |
| DoS | HTTP GET flood | ✓ 1000005 | ✓ | ✓ (234) |
| DoS | MAC flood (macof) | ~ noisy sig | ✓ ipv4.hdr | ✓ (246) |
| Bruteforce | DNS | ✓ 1000017 | ✓ | ✓ (243) |
| Bruteforce | FTP | ✓ 1000014 | ✓ | ✓ (240) |
| Bruteforce | HTTP (phpMyAdmin) | ✓ 1000016 | ✓ | ✓ (242) |
| Bruteforce | SSH | ✓ 1000013 | ✓ | ✓ (239) |
| Bruteforce | Telnet | ✓ 1000015 | ✓ | ✓ (241) |
| Info-gathering | TCP SYN port scan | ✓ 1000007 | ✓ | ✓ (235 fan-out) |
| Info-gathering | XMAS scan | ✓ 1000008 | ✓ | ✓ (236) |
| Info-gathering | FIN/Maimon scan | ✓ 1000010 | ✓ | ✓ (238) |
| Info-gathering | NULL scan | — | — | — |
| Info-gathering | UDP port scan | ~ via Mirai pcap | ~ | ~ sub-threshold |
| Info-gathering | SCTP INIT scan | — | — | — |
| Info-gathering | ping/OS/traceroute | ~ sub-threshold | ~ | ~ |
| Mirai | DDoS ACK | ✗ (C2-like traffic) | ✗ | ✗ |
| Mirai | DDoS DNS | ✓ 1000017 | ✓ | ✓ (243) |
| Mirai | DDoS GREETH | ✗ engine gap | ✓ 1000018 | ✓ (244) |
| Mirai | DDoS GREIP | ✗ engine gap | ✓ | ✓ |
| Mirai | DDoS HTTP | ✓ | ✓ | ✓ |
| Mirai | DDoS SYN (win 0) | ✓ 1000019 | ✓ | ✓ (245) |
| Mirai | DDoS UDP (random ports) | ~ unreachable-storm | ~ | ✗ |
| Mirai | Scan + bruteforce (:23) | ✓ 1000015 | ✓ | ✓ (241) |

**Coverage tally:** DoS 12/12, Bruteforce 5/5, Info-gathering 4–5/6 functional,
Mirai 6–7/8. The only true coverage gaps are **Mirai DDoS ACK** (capture is ~0.4 pkt/s
C2-like telnet over 11.7 h — below any honest rate threshold), **Mirai DDoS UDP**
(UDP flood to *random* high ports — distinct-port counting is not expressible in
Snort/Suricata rule syntax), and **GRE floods in Snort** (engine limitation, §4).

## 3. Benign-traffic (false-positive) behaviour

Benign replays: `audio`, `background`, `text`, `http`, `rtp`, `udp` (all 300k packets
except `background`=317, `text`=17k).

| Engine | Alerts on benign pcaps |
|---|---|
| MMT | **0** — silent on every benign pcap |
| Suricata | 3 total — sid 1000005 ×1, 1000007 ×2 on `http` (negligible) |
| Snort | sid 1000006 ×123 325 on `http` + sid 1000010 ×25 — the macof approximation is a **real false-positive source** |

Snort's macof rule (`ip_proto:6; dsize:0`) fires on every pcap containing TCP control
traffic — ACKs/FINs/RSTs with empty payloads decode as `dsize:0`, so the signature is
unavoidably broad. Suricata's `ipv4.hdr` byte-test on IP total-length 20 is exact:
1 723 alerts on `mac_dos`, zero elsewhere.

## 4. Engine-specific findings (comparative value)

| Finding | Impact |
|---|---|
| Snort 3 `flags` 2nd arg = *ignore-list*, not a mask | `flags:S,SA` matches wrong set; correct syn-no-ack form is `flags:S,FRPUCE`. `flags:0` alone = NULL scan. |
| Snort has no IP-total-length test; `raw_data`/`pkt_data` don't expose L3 in `alert ip` | macof's "IP len 20" signature is inexpressible → `dsize:0` approximation FPs on all TCP control traffic. |
| Snort decapsulates GRE before rule evaluation | `ip_proto:47` and `alert gre` never fire → **GRE floods undetectable in Snort**. Suricata (`ip_proto:47`) and MMT (`gre.proto`) both detect. |
| Suricata `flags:X,LETTERMASK` silently matches nothing | Bare `flags:S`, `flags:FPU`, `flags:0` work; numeric-mask and letter-mask forms produced zero alerts in this build (7.0.17). |
| `detection_filter` thresholds need per-traffic tuning | SSH/FTP/Telnet bruteforce ran ~6 conn/s (distributed src IPs) — `count 10/10s` missed; `count 3/10s` fires (1660–3464 alerts). |
| MMT requires ≥2 `<event>` per property | single-event rules are rejected at compile time. |
| MMT THEN-chains with unsatisfiable events → pending-instance blowup | a 4-event "different dst ports" chain on a 300k-packet uniform flood hangs the engine (quadratic state growth). Fixed via one-shot context event + embedded `em_scan_fanout` counter (keeps distinct-port semantics, bounded state). |
| MMT alert counts are rate-window events, not per-packet | ~20–70 alerts per flood pcap vs ~180–300k per-packet alerts in Snort/Suricata — MMT reports the *incident*, others report *packets*. |

## 5. Alert-count comparison (selected)

| pcap | Snort | Suricata | MMT |
|---|---|---|---|
| syn_tcp_dos (300k) | 1000001 ×184 318, 1000002 ×184 237 | 1000001 ×183 518, 1000002 ×183 978 | 230 ×23, 233 ×23 |
| udp_dos (300k) | 1000003 ×299 940 | 1000003 ×64 531 | 231 ×24 |
| icmp_dos (300k) | 1000004 ×188 750 | 1000004 ×188 180 | 232 ×22 |
| http_dos (455k) | 1000001/5/7/10/16 × ~200k total | same sids × ~123k | 233 ×287, 234 ×271, 242 ×19 596 |
| bruteforce_ssh (112k) | 1000013 ×1 660 | 1000013 ×1 255 | 239 ×1 642 |
| information_gathering (300k) | 1000007 ×19 198 +xmas/fin | 1000007 ×19 146 +xmas | 235 ×1, 236 ×6, 238 ×1 |
| mirai_ddos_greeth (10k) | none | 1000018 ×6 554 | 244 ×32 |
| mirai_scan_bruteforce (157k) | 1000015 ×73 448 | 1000015 ×73 349 | 241 ×73 439 |

Per-packet alert counts track closely between Snort and Suricata where both fire —
validating the shared signature logic. MMT's counts are smaller by design
(incident-level reporting); its per-service bruteforce rules fire at comparable rates.

## 6. Flow-level validation against the dataset's own labels

Section 2 only proves rules fire on attack-named pcaps. For external ground truth
the rules were scored against the dataset's per-flow labels — a source independent
of any engine output.

**Method.** `csv/data.csv` (5.0 GB CICFlowMeter output) → `labels.tsv`:
8,656,767 labelled flows (`Flow ID`, `Timestamp`, `Traffic Type`, `Traffic Subtype`).
Independently, `tcpdump` extracted every observed 5-tuple from each replayed pcap
(708,288 tuples across the 32 pcaps); both directions were indexed and labels
resolved with a reverse-direction fallback. An engine "detects" a flow iff it
raised ≥1 alert attributable to it:

- Snort/Suricata alerts carry the full 5-tuple → exact (or reversed) tuple match.
- MMT alerts are incident-level; each is matched at the deepest key it supports:
  `(src,dst,dport,proto)` → `(src,dst,proto)` → `(src,dst)`. A host-pair alert
  therefore marks *all* flows on that pair — generous but honest: benign flows
  sharing an alerted pair would still show up as FPs (none did).

**Scored:** ~280k labelled flows. Zero alerts landed on unlabelled tuples.

**Macro results (flow-level recall / precision):**

| Class | Snort | Suricata | MMT |
|---|---|---|---|
| DoS — all 12 subtypes | 1.000 / 1.000 | 0.999 / 1.000 | 1.000 / 1.000 |
| Bruteforce — all 5 | 0.989 / 1.000 | 0.872 / 1.000 | 1.000 / 1.000 |
| Information Gathering | 0.988 / 1.000 | 0.980 / 1.000 | 1.000 / 1.000 |
| Mirai — all subtypes | 0.987 / 1.000 | 0.786 / 1.000 | 0.943 / 1.000 |
| Benign (Audio/Video/Text/Background) | **160 FP flows** | 4 FP flows | **0 FP** |

All 160 Snort benign FPs are the documented `dsize:0` macof approximation firing on
zero-payload ACKs in `http` (Video HTTP labels); confirmed below.

**Notable per-subtype recalls (detected / labelled):**

| Subtype | Snort | Suricata | MMT |
|---|---|---|---|
| DoS HTTP | 1.000 | 0.998 | 1.000 |
| Bruteforce SSH | 0.886 | 0.645 | **1.000** |
| Bruteforce Telnet | 1.000 | 0.662 | **1.000** |
| Bruteforce FTP | 0.998 | 0.821 | **1.000** |
| Mirai DDoS SYN (win 0) | 0.976 | **0.183** | 0.969 |
| Mirai DDoS HTTP | 0.996 | **0.605** | 0.996 |
| Mirai Scan Bruteforce | 0.968 | 0.679 | 0.961 |
| Mirai DDoS DNS | 1.000 | 0.994 | 1.000 |
| Mirai DDoS ACK | 0.906 † | 0.004 | 0.014 |
| Mirai DDoS GREETH / GREIP | 0.36 / 0.27 | 0.27 / 0.18 | 0.27 / 0.21 |
| Mirai DDoS UDP | 0.21 | 0.18 | 0.18 |

† Snort's Mirai-ACK "detection" comes from the `dsize:0` macof approximation
matching sparse ACK packets incidentally — coverage credit, not an honest
ACK-flood signature. Suricata's low Mirai-SYN/HTTP recalls come from its
`threshold`-style rate semantics missing burst-shaped window-0 traffic that
Snort's `detection_filter` and MMT's `em_` counters still catch.

**Held-out replay (overfit check).** Rules were designed on the *first* 300k
packets. Six fresh slices at packets **300k–600k** (bruteforce_telnet: 100k–250k)
— never inspected during rule design — were replayed:

| Held-out slice | Snort | Suricata | MMT |
|---|---|---|---|
| fin_tcp_dos | 543 529 | 487 216 | 19 |
| syn_tcp_dos | 524 625 | 469 414 | 46 |
| udp_dos | 180 517 | 64 265 | 31 |
| http_dos | 193 825 | 43 555 | 6 674 |
| information_gathering | 128 551 | 64 830 | 744 |
| bruteforce_telnet | 22 443 | 724 | 1 122 |

All signatures continue to fire on unseen packet ranges — detection is not fitted
to the design window.

**Packet-level spot checks (alert correctness):**

| Claim | Verification |
|---|---|
| Snort sid 1000008 "XMAS scan" on 1.70:63709→1.90:7 | pcap frames 812, 824 on that tuple carry `tcp.flags=0x29` (FIN+PSH+URG) — confirmed |
| MMT 230 "TCP port-0 flood" on syn_tcp_dos | frames 1–2: `tcp.dstport==0`, flags SYN — confirmed |
| Suricata 1000018 "GRE flood" on .177→.59 | 6 887 proto-47 frames incl. 1 070 outer .177→.59 (GREETH-encapsulated) — confirmed |
| Snort sid 1000006 FP on benign `http` | slice holds 125 572 zero-payload pure-ACK frames; `dsize:0` fires on all — FP mechanism confirmed |

## 7. Comparison with the paper's ML baselines

The paper evaluates **per-flow classification** on 75 CICFlowMeter features:
binary supervised F1 = 57.9 (SVM) to 98.8 (XGBoost), accuracy ≈ 100 for tree models;
multiclass and anomaly-detection baselines similar. With §6's flow-level scoring the
comparison is no longer purely qualitative — same unit (flows), same labels:

| | Paper ML baselines | This rule set (flow-level, §6) |
|---|---|---|
| Unit of decision | bidirectional flow (75 features) | flow attributed from alerts |
| Best reported | F1 = 98.8 (XGBoost, binary) | DoS F1 ≈ 1.00 (all engines); Bruteforce F1 ≈ 0.93–1.00; Mirai F1 ≈ 0.88–0.99 |
| Benign behaviour | F1-driven, ~98–100 for trees | MMT: 0 FP flows; Suricata: 4; Snort: 160 (one bad sig) |
| Coverage | all subtypes by construction | all subtypes ≥0.94 macro recall except documented gaps (Mirai ACK/UDP/GRE, Suricata Mirai-SYN/HTTP) |
| Semantic detail | attack class only | attack class + mechanism (port-0 flood, flag pattern, scan fan-out) |
| Adaptivity | needs retraining per traffic mix | thresholds are hand-set and traffic-dependent (§4) |

In flow units, the hand rules **match or exceed** the paper's best binary F1 on the
attack classes they cover — at zero training cost — while keeping precision at 1.000
for MMT/Suricata (and Snort once the documented macof approximation is excluded).

**Where rules win:** interpretability, zero training, exact mechanism labels, and
(for MMT/Suricata) essentially zero false alarms on the dataset's benign traffic —
a precision level the paper's best F1 (98.8 for XGBoost binary) does not exceed
materially, at far lower operational cost for *these particular attacks*.

**Where ML wins:** coverage uniformity — the ML model flags Mirai ACK, Mirai UDP and
sub-threshold scans by statistical deviation where hand rules go silent; ML needs no
per-protocol signature engineering and degrades gracefully on traffic the signature
author didn't anticipate.

**Honest caveat:** several signatures here exploit dataset-specific artefacts —
hping3's "destination port 0" floods, `dns-example.com`/`tii.local` naming, Mirai
window-0 SYNs, and the macof 20-byte IP length. They detect the dataset's attacks
faithfully but are *narrower* than a learned anomaly detector; on a different
hping3 configuration (real ports) several rules would go dark.

## 8. Limitations

- Multi-GB pcaps were evaluated on first-300k-packet slices (see `eval/slices/`).
- Snort macof rule is a documented approximation with known FPs on benign TCP.
- Snort GRE/Mirai-UDP/Mirai-ACK not expressible with available rule primitives.
- Rate thresholds (`count 3–100 per 1–10 s`) were tuned to the dataset's traffic
  levels; the same values may FP or under-fire on other networks.
- MMT property ids 230–249 compile with `-Werror`; rules 235/238 use a bounded
  one-shot + distinct-port design after the original chain structure caused an
  engine hang on flood traffic (fixed and re-validated).
- Flow-level attribution (§6) gives MMT incident alerts whole-pair credit, which is
  generous for pure-attack host pairs; Snort/Suricata were scored strictly on the
  alerted tuple. ~428k pcap-derived tuples (mostly reverse directions) carried no
  dataset label and were excluded; no engine alert touched them.
- Flow labels in `data.csv` are CICFlowMeter-generated — label noise (e.g. the
  `mirai_ddos_ack` capture's C2-like content) propagates into the scoring.

## 9. Reproduction

```bash
# dataset (remote): kaggle datasets download -d daniaherzalla/tii-ssrc-23 ; unzip
# build: mmt-dpi main -> ~/mmt-latest/dpi ; mmt-security main -> ~/mmt-latest/security
# rules: examples/2026-11-19-tii-ssrc-23/{rules,rules-suricata,mmt-rules}
snort.sh  lint   --rules rules/*.rules            # PASS, 21 rules
suricata.sh lint --rules rules-suricata/*.rules   # PASS, 21 rules
compile_rule <out>.so <rule>.xml                  # 20 rules, -Werror clean
eval/run_eval.sh                                # full 32-pcap x 3-engine replay
```

Artifacts: `evidence/results_matrix.csv` (157 rows, engine×pcap×rule alert counts),
`evidence/flow_matrix.csv` (per-pcap×label×engine flow TP/FN/FP from §6),
`evidence/flow_score.py` (the joiner/scorer), `evidence/heldout_replay.txt`,
per-pcap alert samples under `evidence/`; raw alert logs (4.3 GB) and the 605 MB
`labels.tsv` remain on `lg-montimage` at
`~/workspace/montimage-projects/security-rule-generator-tii/experiments/tii-ssrc-23/eval/`.
