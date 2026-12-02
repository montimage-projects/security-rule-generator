# Kitsune Network Attack dataset (NDSS 2018): SecRuleGen rules vs the paper's Suricata/ET baseline

Issue [#89](https://github.com/montimage-projects/security-rule-generator/issues/89). Rules for
**mmt-security**, **Snort 3** and **Suricata 7**, written by the three generator skills from the attack
descriptions alone, replayed on the 9 Kitsune captures and scored per packet against the dataset's own
labels. They are compared with the paper's Suricata + Emerging Threats baseline (Mirsky et al., NDSS 2018,
Fig. 9), with Kitsune's own AUC, and with a re-run of today's ET Open on the same captures.

**Result: PARTIAL.** Rules exist for 8 of the 9 attacks (MMT) and 6 of 9 (Snort, Suricata). On the 9
execute parts, our Snort rules reach a binary AUC of **0.999 on OS Scan** and **1.000 on SSDP Flood**, where
the paper's Suricata+ET scored 0.50001 on both and Kitsune scored 0.948 and 0.99984. Our Suricata rules match
SSDP Flood (1.000) but not OS Scan. MMT reaches **0.862 on Video Injection** (Kitsune 0.854). On the other
attacks every signature engine, ours and ET, stays at or below 0.52, with one exception: MMT on Active
Wiretap reaches 0.704 under pair attribution (0.523 strict), because rule 256 loosely overlaps the relayed
RTP stream; it is a loose rule, not a wiretap detector (section 4.3). Section 5 shows why: for SYN DoS,
Fuzzing, ARP MitM and Mirai the packets labelled malicious are not the packets a signature for the named attack
looks at.

## 1. Setup

| Component | Version / source |
|---|---|
| Host | `lg-montimage` (Ubuntu, x86_64, 16 cores, 31 GB). Nothing ran on macOS |
| Dataset | UCI id 516, DOI [10.24432/C5D90Q](https://doi.org/10.24432/C5D90Q), `kitsune+network+attack+dataset.zip` (18,983,482,133 bytes, downloaded 2026-12-02). CC BY 4.0. Only the `*_pcap.*` and `*_labels.csv` files were extracted |
| MMT-Security | 1.2.20 (`a78a4fd`), the existing `~/workspace/montimage/mmt-security-tii` build used read-only; rules compiled into a separate run dir that loads only the 10 Kitsune rules |
| MMT-DPI | 1.10.3 (`fdaaed7b`), `LD_LIBRARY_PATH=~/mmt-latest/dpi/lib` |
| Snort | 3.7.3.0, Docker `snort-rule-generator/snort:3.7.3.0` (`d3fd490660a5`) via `skills/snort-rule-generator/scripts/snort.sh`, with `pkt_num eth_src eth_dst` added to the `alert_json` fields |
| Suricata | 7.0.17, Docker `jasonish/suricata@6f915ca62512` via `skills/suricata-rule-generator/scripts/suricata.sh` |
| ET Open | Suricata 7.0.17 ruleset, 53,116 enabled rules as shipped, 0 load failures (`evidence/et-open/`). Replayed with `HOME_NET=[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]` and `EXTERNAL_NET=any`, not ET's default `!$HOME_NET`: the whole testbed is RFC 1918, so with the default every `$EXTERNAL_NET -> $HOME_NET` rule could never fire. The same vars are used for every capture; the paper does not give its own |

The paper's ruleset was ET as of 2017-11-14 with 13,465 rules (paper ref. [40]). No copy of it was found:
the Wayback Machine holds no `emerging.rules.tar.gz` from Oct 2017 to Jan 2018, only directory listings and
md5 files. The re-run therefore uses current ET Open, which is about four times larger.

### 1.1 Captures and split

| Capture | Packets | Paper Table III | Attack packets (labels) | First attack packet | Split (first execute packet) | Split rule | Frames cut to 200 B (first 300k, `cut_frames.tsv`) |
|---|---|---|---|---|---|---|---|
| ARP MitM | 2,504,267 | 2,504,267 | 1,145,272 | 1,300,001 | 1,000,001 | first-1M-packets | 280,367 (93%) |
| Fuzzing | 2,244,139 | 2,244,139 | 432,783 | 1,300,006 | 1,000,001 | first-1M-packets | 272,290 (91%) |
| Mirai | 764,137 | 764,137 | 642,516 | 121,622 | 85,381 | time-52.0min | 1,199 (0.4%) |
| OS Scan | 1,697,851 | 1,697,851 | 65,700 | 1,314,659 | 1,000,001 | first-1M-packets | 241,206 (80%) |
| SSDP Flood | 4,077,266 | 4,077,266 | 1,439,604 | 2,613,443 | 1,000,001 | first-1M-packets | 175,524 (59%) |
| SSL Renegotiation | 2,207,571 | 6,084,492 | 92,652 | 1,320,012 | 1,000,001 | first-1M-packets | 169,198 (56%) |
| SYN DoS | 2,771,276 | 2,771,276 | 7,038 | 2,682,350 | 1,000,001 | first-1M-packets | 178,905 (60%) |
| Video Injection | 2,472,401 | 2,472,401 | 102,499 | 2,131,051 | 1,000,001 | first-1M-packets | 293,872 (98%) |
| Active Wiretap | 2,278,689 | 4,554,925 | 923,216 | 1,300,001 | 1,000,001 | first-1M-packets | 280,816 (94%) |


- **Packet counts.** Two published captures are smaller than the paper's Table III: Active Wiretap
  (2,278,689 vs 4,554,925) and SSL Renegotiation (2,207,571 vs 6,084,492). The label files match the pcaps
  one row per packet in all nine.
- **Split.** The eight surveillance captures train on packets 1–1,000,000 and are scored on the rest. Mirai
  is split at 52.0 minutes after its first packet (packet 85,381). Its first attack packet (121,622) falls
  in the execute part, so the fallback rule was not needed.
- **No attack packet is in any train part.** Every capture's first label=1 packet comes after its split. The
  train parts are benign only, so they could not have served to tune detection, and they were not used for
  that (section 2).

### 1.2 Pipeline

`evidence/scripts/` holds the harness, a parameterised copy of the TII-SSRC-23 scripts (`env.sh` sets the
paths). The TII bundle itself was not edited.

1. `prep.sh` and `split.py`: extract, run `capinfos`, count labels, fix the split (`captures.tsv`).
2. `pkt_table.sh`: one tshark row per packet (`frame.number`, time, MACs, IPs, proto, ports, ARP
   addresses). These tables stay on the remote host: 21 M rows.
3. `run_all.sh` and `run_one.sh`: every ruleset on every **full** capture, so flow state carries over the
   split. `alerts.py` stream-converts each raw alert log into a per-alert table (Snort `pkt_num`,
   Suricata `pcap_cnt`, MMT trace timestamp) plus the TII aggregates, then deletes the raw log.
4. `score.py` and `score_all.sh`: packet-level scoring of the execute parts (`scores.csv`,
   `detection.csv`).
5. `profile.py` and `posthoc.sh`: post-hoc look at the labelled packets, run after the scores were final
   (`attack_profile.tsv`, `posthoc.txt`). `posthoc.sh` also recounts the cut frames (`cut_frames.tsv`).

All 36 replays exited 0, and Snort and Suricata analysed every packet of every capture (`runs/*/*/status`).
Wall time for the whole matrix was about 4 minutes; MMT on Mirai was the slowest job at 230 s.

## 2. Fairness

- **Rules were written blind.** One subagent per engine ran its generator skill (`mmt-rule-generator`,
  `snort-rule-generator`, `suricata-rule-generator`) in unattended mode. Its inputs were the attack table
  from the issue, the testbed description in the paper, public tool sources, and lab traffic. Each was
  forbidden to open, list or replay anything under `~/datasets/kitsune`. Each confirms it did not
  (`rulegen/*.md`); the Snort writer notes it listed the parent work directory once, seeing only folder
  names.
- **Lab traffic, not Kitsune traffic.** MMT 254 (nmap `-O`), 260 (hping3) and 261 (openssl renegotiation)
  were proven on cyberlab captures. Everything else was tested on Scapy-crafted or Docker-lab pcaps labelled
  as such (`lab/`). All three writers applied the 200-byte snap to their test traces.
- **No rule changed after the first replay.** The rule files in this bundle are the ones replayed. My own
  look at the dataset before the replays was metadata only (packet counts, link type, label counts,
  first-attack index, share of cut frames). The content checks in section 5 came after scoring.
- **Train parts were not used.** They hold no attack packets (section 1.1). Alerts raised there are reported
  as benign-traffic false positives (section 4).

## 3. Rules

| Attack | MMT | Snort | Suricata | No-rule reason |
|---|---|---|---|---|
| OS Scan | 254 | 1000001, 1000011, 1000012 (nmap OS probes), 1000016 (SYN port scan) | 1000001, 1000021 | |
| Fuzzing | 255 | 1000002 | 1000002 | |
| Video Injection | 256 | — | — | Snort, Suricata: the signal is a cross-packet RTP sequence/SSRC break, and RTP frames exceed 200 B |
| ARP MitM | 257 | — | — | Snort 3 and Suricata 7 rules cannot match ARP (Snort's `arp_spoof` is an inspector config, not a rule) |
| Active Wiretap | — | — | — | All: a transparent L2 bridge changes only timing |
| SSDP Flood | 259 | 1000006 | 1000006 | |
| SYN DoS | 260 | 1000007 | 1000007 | |
| SSL Renegotiation | 261 | 1000008 | 1000008 (+ helper 1000022) | |
| Mirai | 262 (telnet brute force), 263 (scan, seq = dst IP), 264 (Mirai credentials) | 1000009, 1000010, 1000015 | 1000009, 1000010 | |

Rule files: `mmt-rules/` (10 XML), `rules/` (11 Snort rules, one file per sid) and `rules-suricata/` (9
Suricata rules, one file per sid). `kitsune.rules` in `rules/` and `rules-suricata/` is kept for comparison runs: the combined file the replays loaded, repeating the per-sid files, not a separate rule.
Each rule starts with an `Attack:` / `Signal:` /
`Sources:` header. The per-engine notes in `rulegen/` hold the signals, thresholds, lab results and the
writers' unattended questions.

All rules were loaded together on every capture, as a deployed IDS would load them. A packet counts as
detected whichever rule fired.

## 4. Results

### 4.1 Scoring

Only the execute parts are scored. Ground truth is the per-packet label. Three attributions map alerts to
packets; the same definitions apply to every engine, ET included:

- **pkt:** the alert was raised on this very packet (Snort `pkt_num`, Suricata `pcap_cnt`). Closest to the
  paper's packet-level scoring. Not defined for MMT, which reports incidents rather than packets.
- **strict:** an execute-part alert carries the packet's bidirectional 5-tuple; for ARP, the sender's
  (MAC, IP) binding. MMT alerts that name no ports fall back to (proto, {ip, ip}). The match is not
  time-bounded: it marks the whole flow. Because it is bidirectional, a victim's replies count with the
  attacker's packets, but Kitsune labels most replies 0, so strict inflates FPR (OS Scan: 0.10).
- **pair:** an alert on the same host pair within ±60 s of the packet. For ARP the pair is {sender IP,
  target IP}; MMT's ARP alerts (rule 257) name only the sender (MAC, IP), so an ARP packet counts when its
  sender or target IP is a sender IP that 257 alerted on within ±60 s. The issue asked for "at or after
  the alert time within the rule's window". The window is symmetric because a threshold alert fires *after*
  the packets that triggered it. 60 s is one window for every rule.

**Binary AUC = (TPR + 1 − FPR) / 2**, the single ROC point of a binary detector, computed the same way as
the paper's 0.5 for Suricata. Each cell below is **TPR / FPR / binary AUC** on the execute part.

| Attack | Snort (ours), pkt | Suricata (ours), pkt | MMT (ours), strict | MMT (ours), pair | ET Open re-run, pkt | ET Open re-run, pair | Paper: Suricata+ET AUC / EER | Paper: Kitsune m=10 / m=1 AUC |
|---|---|---|---|---|---|---|---|---|
| ARP MitM | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0016 / **0.499** | 0.000 / 0.0016 / **0.499** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.50001 / 0.50001 | 0.58423 / 0.79499 |
| Fuzzing | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.5 / 0.5 | 0.99995 / 0.99997 |
| Mirai | 0.012 / 0.0000 / **0.506** | 0.012 / 0.0000 / **0.506** | 0.028 / 0.0003 / **0.514** | 0.041 / 0.0023 / **0.519** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.50046 / 0.50023 | 0.99919 / 0.99857 |
| OS Scan | 0.997 / 0.0000 / **0.999** | 0.000 / 0.0000 / **0.500** | 0.998 / 0.1037 / **0.947** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.998 / 0.1037 / **0.947** | 0.50001 / 0.5 | 0.94805 / 0.94806 |
| SSDP Flood | 1.000 / 0.0000 / **1.000** | 0.999 / 0.0000 / **1.000** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 1.000 / 0.0105 / **0.995** | 0.50001 / 0.50001 | 0.99984 / 0.99997 |
| SSL Renegotiation | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.004 / 0.2395 / **0.382** | 0.032 / 0.2900 / **0.371** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.73159 / 0.34539 | 0.97353 / 0.9392 |
| SYN DoS | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.50003 / 0.50002 | 0.95024 / 0.92289 |
| Video Injection | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.999 / 0.2751 / **0.862** | 0.633 / 0.0003 / **0.816** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.5006 / 0.4997 | 0.85378 / 0.80458 |
| Active Wiretap | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.308 / 0.2627 / **0.523** | 0.544 / 0.1371 / **0.704** | 0.000 / 0.0000 / **0.500** | 0.000 / 0.0000 / **0.500** | 0.5 / 0.5 | 0.88221 / 0.90876 |

The full matrix (every ruleset × attribution, with TP/FN/FP/TN) is `evidence/scores.csv`.

### 4.2 Per-attack detection

Did any alert fire after the attack started (in the execute part), how long after the first attack packet,
and how many execute-part alerts:

| Attack | Snort | Suricata | MMT | ET Open |
|---|---|---|---|---|
| ARP MitM | no | no | yes, 89.6 s, 27 alerts | no |
| Fuzzing | no | no | no | no |
| Mirai | yes, 37.3 s, 7695 alerts | yes, 31.7 s, 7771 alerts | yes, 31.7 s, 15486 alerts | no |
| OS Scan | yes, 23.3 s, 131013 alerts | yes, 249.3 s, 2 alerts | yes, 248.8 s, 10 alerts | yes, 23.3 s, 5 alerts |
| SSDP Flood | yes, 9.2 s, 1439578 alerts | yes, 9.1 s, 1438438 alerts | no | yes, 5.0 s, 3 alerts |
| SSL Renegotiation | no | no | yes, 0.4 s, 735 alerts | no |
| SYN DoS | no | no | no | no |
| Video Injection | no | no | yes, 24.5 s, 147 alerts | no |
| Active Wiretap | no | no | yes, 19.1 s, 814 alerts | no |

"Detected" here is not the same as useful:
- MMT on ARP MitM: 257 raised 27 alerts, but the ARP packets themselves are labelled 0 (section 5).
- MMT on SSL Renegotiation: most alerts there are rule 256 false positives (section 4.3).
- Snort on OS Scan: the score comes mostly from the SYN-flood rule 1000007 (65,495 alerts) and the
  port-scan rule 1000016 (65,515). The three nmap OS-probe rules fired once each.

### 4.3 False positives on benign traffic

Alerts raised before the capture's first attack packet / alerts inside the train part (both entirely
benign), plus the packet-level FPR on the execute part:

| Capture | Snort | Suricata | MMT | ET Open |
|---|---|---|---|---|
| ARP MitM | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 0 / 0 | 0 / 0 (pkt FPR 0.0000) |
| Fuzzing | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 0 / 0 | 0 / 0 (pkt FPR 0.0000) |
| Mirai | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 4 / 4 | 0 / 0 (pkt FPR 0.0000) |
| OS Scan | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 0 / 0 | 0 / 0 (pkt FPR 0.0000) |
| SSDP Flood | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 0 / 0 | 0 / 0 (pkt FPR 0.0000) |
| SSL Renegotiation | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 488 / 310 | 0 / 0 (pkt FPR 0.0000) |
| SYN DoS | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 0 / 0 | 0 / 0 (pkt FPR 0.0000) |
| Video Injection | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 0 / 0 | 0 / 0 (pkt FPR 0.0000) |
| Active Wiretap | 0 / 0 (pkt FPR 0.0000) | 0 / 0 (pkt FPR 0.0000) | 0 / 0 | 0 / 0 (pkt FPR 0.0000) |

- **Snort, Suricata and ET Open raised no alert on any benign packet** in any capture. Their pkt FPR is 0
  everywhere; the non-zero strict and pair FPRs come only from attribution (replies, shared host pairs).
- **MMT raised benign alerts in two captures.**
  - SSL Renegotiation: 488 alerts, 310 of them in the train part. These come from rule 256 (RTP
    discontinuity), which fires 1,006 times in that capture on non-video UDP. Rule 256 also fires 812 times
    on Active Wiretap, where it happens to overlap the relayed RTP stream (pair AUC 0.704), so it is a
    loose rule, not a wiretap detector.
  - Mirai: 4 alerts from rule 257 (ARP), before the attack started.
- **MMT strict FPR is high** on SSL Renegotiation (0.24), Video Injection (0.28) and Wiretap (0.26). The
  rule-256 alerts there carry full UDP 5-tuples (`runs/mmt/*/tuples.tsv.gz`); the cause is that strict
  marks whole flows with no time bound. On Video Injection and Wiretap, 256 alerted on the RTP flows
  `192.168.2.13` → `192.168.100.5`, and the execute-part packets of those flows sent before the relay
  started are labelled 0: 376,617 of Video Injection's 376,808 strict FPs and 93,378 of Wiretap's 93,382
  (the rest are ARP packets matching a 257 sender binding). On SSL Renegotiation all 266,973 strict FPs
  are one benign UDP flow, `192.168.3.12:51002` ↔ `192.168.100.5:16868`, on which 256 fired 1,006
  times; the 39 rule-261 alerts sit on the labelled TLS flows.

Rules that fired, per capture (sid ×alerts, whole capture):

| Capture | Snort | Suricata | MMT | ET Open |
|---|---|---|---|---|
| ARP MitM | — | — | 257 ×27 | — |
| Fuzzing | — | — | — | — |
| Mirai | 1000010 ×7695 | 1000010 ×7771 | 257 ×4, 262 ×7715, 263 ×7771 | — |
| OS Scan | 1000001 ×1, 1000007 ×65495, 1000011 ×1, 1000012 ×1, 1000016 ×65515 | 1000001 ×1, 1000021 ×1 | 254 ×7, 262 ×3 | 2002910 ×1, 2010935 ×1, 2010936 ×1, 2010937 ×1, 2010939 ×1 |
| SSDP Flood | 1000006 ×1439578 | 1000006 ×1438438 | — | 2019102 ×3 |
| SSL Renegotiation | — | — | 256 ×1006, 261 ×39 | — |
| SYN DoS | — | — | — | — |
| Video Injection | — | — | 256 ×102, 257 ×45 | — |
| Active Wiretap | — | — | 256 ×812, 257 ×2 | — |

ET Open's alerts were 5 `ET SCAN Suspicious inbound to <db> port` / `Potential VNC Scan` hits on OS Scan
(sids 2002910, 2010935–2010939) and 3 `ET DOS Possible SSDP Amplification Scan in Progress` hits
(2019102) on SSDP Flood. Both are threshold rules (one alert per window), so they score 0.5 under pkt
attribution and about 0.95–0.995 under pair attribution. The paper's Suricata+ET AUCs of 0.50001 are the
packet-level reading of this kind of output.

### 4.4 Secondary run: truncation repaired

Both the Snort and Suricata writers found in their labs that a frame cut to the 200-byte snap is flagged as
truncated (`116:6` / `ipv4.trunc_pkt`) and not decoded past IP. 56–98% of the surveillance frames are
cut (section 1.1, `evidence/cut_frames.tsv`). To check whether that explains the misses, the same rulesets were replayed on copies
made with `tcprewrite --fixlen=trunc` (`repair.sh`). It shrinks each IP length field to the captured bytes
and adds none; packet count and order are unchanged.

The repaired run changed almost nothing (`evidence/scores-repaired.csv`). The only new alerts were 3 from
Suricata 1000008 on SSL Renegotiation (pkt TPR 0, pair AUC 0.508); Snort's OS Scan count moved by 16 alerts. So
**truncation is not why the rules missed**: the frames the rules look for are short ones (SYNs, M-SEARCH
requests, request lines), which were never cut. Section 5 gives the real reasons. MMT was not re-run, since
it already decodes cut frames: it reports the captured payload length.

### 4.5 Other public rulesets

Added after the first PR review round, to see whether any freely available ruleset covers these attacks.
Five more sets were replayed on the same captures and scored the same way (sources, hashes and load
notes: `evidence/public/README.md`). Each cell is **pkt AUC / pair AUC** (strict is in
`evidence/scores.csv`):

| Attack | Snort 3 community (4,041) | Snort port_scan + arp_spoof | Suricata shipped events (369) | TGI hunting (256) | PT AttackDetection (186) |
|---|---|---|---|---|---|
| ARP MitM | 0.500 / 0.616 | 0.500 / 0.565 | 0.599 / 0.502 | 0.500 / 0.500 | 0.500 / 0.500 |
| Fuzzing | 0.500 / 0.500 | 0.500 / 0.726 | 0.554 / 0.501 | 0.500 / 0.500 | 0.500 / 0.500 |
| Mirai | 0.400 / 0.382 | 0.492 / 0.305 | 0.498 / 0.498 | 0.500 / 0.500 | 0.500 / 0.500 |
| OS Scan | 0.500 / 0.947 | 0.500 / 0.775 | 0.140 / 0.052 | 0.500 / 0.500 | 0.500 / 0.500 |
| SSDP Flood | 1.000 / 0.931 | 0.500 / 0.852 | 0.207 / 0.500 | 0.500 / 0.500 | 0.500 / 0.500 |
| SSL Renegotiation | 0.500 / 0.500 | 0.500 / 0.245 | 0.713 / 0.496 | 0.500 / 0.500 | 0.500 / 0.500 |
| SYN DoS | 0.500 / 0.500 | 0.500 / 0.355 | 0.574 / 0.378 | 0.500 / 0.500 | 0.500 / 0.500 |
| Video Injection | 0.500 / 0.750 | 0.500 / 0.358 | 0.501 / 0.501 | 0.500 / 0.500 | 0.500 / 0.500 |
| Active Wiretap | 0.500 / 0.473 | 0.500 / 0.534 | 0.598 / 0.501 | 0.500 / 0.500 | 0.500 / 0.500 |

Alerts on the whole capture / alerts before the first attack packet (benign):

| Capture | Snort 3 community (4,041) | Snort port_scan + arp_spoof | Suricata shipped events (369) | TGI hunting (256) | PT AttackDetection (186) |
|---|---|---|---|---|---|
| ARP MitM | 72 / 8 | 55 / 18 | 2339489 / 1215042 | 0 / 0 | 0 / 0 |
| Fuzzing | 0 / 0 | 51 / 27 | 2035165 / 1179726 | 0 / 0 | 0 / 0 |
| Mirai | 58392 / 36485 | 4054 / 2437 | 1599 / 851 | 0 / 0 | 0 / 0 |
| OS Scan | 10 / 0 | 36 / 29 | 1259313 / 1056797 | 0 / 0 | 0 / 0 |
| SSDP Flood | 2879384 / 235 | 459 / 448 | 1543369 / 1533622 | 0 / 0 | 0 / 0 |
| SSL Renegotiation | 47 / 47 | 288 / 139 | 1306823 / 771633 | 0 / 0 | 0 / 0 |
| SYN DoS | 108 / 106 | 503 / 481 | 1684184 / 1634581 | 0 / 0 | 0 / 0 |
| Video Injection | 307 / 285 | 288 / 239 | 2421209 / 2086749 | 0 / 0 | 0 / 0 |
| Active Wiretap | 55 / 17 | 42 / 21 | 2119700 / 1212786 | 0 / 0 | 0 / 0 |

- **Snort 3 community rules** catch the SSDP Flood exactly (pkt AUC 1.000, `SERVER-OTHER SSDP M-SEARCH
  ssdp-all potential amplified DDoS attempt`, sid 45157, plus `INDICATOR-SCAN UPnP service discover
  attempt`, 1917). That matches our Snort and Suricata rules. Their other hits are ICMP and SNMP
  informational rules (`PROTOCOL-ICMP PING`, `… port unreachable`, `PROTOCOL-SNMP request tcp`), which
  fire on benign traffic too (Mirai pkt AUC 0.400) and, credited to the host pair, on the OS Scan
  attacker (pair 0.947 from 10 alerts).
- **Snort's `port_scan` and `arp_spoof` inspectors** report incidents, so pkt AUC is 0.5 everywhere. Under
  pair attribution `port_scan` reaches 0.775 on OS Scan, but both inspectors alert throughout the benign
  parts (18–481 alerts per capture before the attack starts; `arp_spoof` 112:1 is "unicast ARP request").
- **Suricata's shipped event rules** are dominated by `SURICATA IPv4 truncated packet` (2200003), which fires on
  every 200-byte-cut frame. That gives high TPR and FPR together, so the AUC sits around 0.5 (0.713 on
  SSL Renegotiation, where more attack than benign frames are cut). This is an artefact of the
  truncation, not detection.
- **TGI hunting and PT AttackDetection rules** raised no alert on any capture. Hunting rules look for
  tooling domains, user agents and policy events; the PT rules look for specific CVE exploits. Neither
  shows up in these attacks.

So none of the extra public sets changes the picture of §4.1. The one attack a public signature covers
well, SSDP Flood, is also the one our rules cover. Nothing public detects OS Scan at packet level, and
nothing detects the other seven attacks.

## 5. Why most attacks are missed: what the labels mark

`attack_profile.tsv` and `posthoc.txt` describe the execute-part packets labelled 1. These checks ran
after scoring, and no rule was changed afterwards.

| Capture | What the label=1 packets are |
|---|---|
| SYN DoS | 5,312 of the 7,038 are ACK/PSH packets of **one HTTPS session**, camera `192.168.3.11:443` → `192.168.100.5:63453`. The execute part holds **25 SYNs to the camera in total**. No SYN flood is visible, so no SYN-flood rule (ours or ET) can fire |
| Fuzzing | 424,453 are the camera's UDP video stream to the DVR (`192.168.2.13` → `192.168.100.5`), labelled as relayed. The fuzzer's own 8,324 packets are **UDP to port 51002, mostly IP fragments**, not HTTP CGI requests. All three writers built HTTP request-line rules from the issue's "random commands sent to the cameras' web-server CGIs" |
| ARP MitM | The 1,145,272 labelled packets are relayed camera → DVR traffic. **No ARP packet is labelled 1** (ARP share 0.000), so even a perfect ARP-poisoning alert scores TPR 0 at packet level |
| Mirai | 86.4% (554,848) are **ARP broadcasts from one infected device**. The telnet scan (6/23: 9,466) and brute force are a small slice, which caps any telnet/scan rule at a few % TPR |
| SSL Renegotiation | 88,812 are the camera's TLS packets from port 443 (`192.168.3.11` → `192.168.100.5`). Our rules count client handshake records or encrypted ChangeCipherSpec. Snort and Suricata 1000008 stayed silent; MMT 261 fired 39 times |
| OS Scan | 65,564 of 65,700 are `192.168.2.7` → `192.168.2.1`, mostly nmap's SYN port-scan phase, which is why the generic SYN rules carry Snort's 0.997 TPR |
| SSDP Flood | 1,439,599 unicast SSDP packets `192.168.3.11` → `192.168.100.5:1900` in 67 s: the case a rate rule is built for |
| Video Injection | 102,485 RTP packets `192.168.2.13` → `192.168.100.5` (ports 18844, 24934), which MMT 256 tracks |

Two of these (SYN DoS, Fuzzing) mean that the published capture does not show the attack as the paper's
Table III names it: no flood of SYNs, and no web-CGI fuzzing. Two others (ARP MitM, Mirai) mean that the
labels mark the consequence of the attack (relayed or post-infection traffic) rather than the attack's
packets. Packet-level TPR therefore measures something a signature cannot see, which is also why the paper's
Suricata sits at 0.5.

## 6. Limits

- **200-byte truncation.** Payload rules see at most ~146 bytes of TCP payload. Snort and Suricata do not
  decode a cut frame past IP; the repaired run shows this did not change the outcome here (4.4).
- **MitM labelling.** For ARP MitM, Video Injection and Active Wiretap every relayed packet is labelled 1, so
  packet-level TPR rewards detectors that flag whole host pairs, not the attack packets.
- **Packets vs incidents.** Snort and Suricata report packets; MMT and threshold-style ET rules report
  incidents (one alert per window). pkt attribution is undefined for MMT, and strict and pair favour
  incident-style alerts. All three are reported, with the same definitions for every engine.
- **ET snapshot.** The 2017 ET ruleset was not found; current ET Open (53,116 rules) was used instead.
- **Lab traces.** Only MMT 254, 260 and 261 were proven on real tool traffic (cyberlab); the rest on crafted
  or Docker-lab traces, so every rule is at most PARTIAL by the skills' own standard. SFuzz, Saddam,
  THC-SSL-DOS and Mirai were re-implemented from their sources, or approximated with openssl, not run.
- **Skill steps not run.** No `check/` registration or regression in mmt-security (that checkout was used
  read-only). Neither `check_attack_signal.py` nor the cyberlab provenance step of `test_rule.sh` was run
  for the crafted traces (`rulegen/*.md`).
- **Paper numbers.** The baseline values were read from the rendered Fig. 9, as given in the issue.

## 7. Reproduction

```bash
# on lg-montimage; paths are defaults in evidence/scripts/env.sh (override via env)
mkdir -p ~/datasets/kitsune && cd ~/datasets/kitsune
wget -c https://archive.ics.uci.edu/static/public/516/kitsune+network+attack+dataset.zip -O kitsune.zip
H=<repo>/examples/2026-12-02-kitsune/evidence/scripts
bash $H/prep.sh                       # extract pcaps + labels, captures.tsv (split)
chmod 644 ~/datasets/kitsune/extracted/*/*   # the zip stores 0700 files; the engine containers must read them
for n in $(awk 'NR>1{print $1}' ~/experiments/kitsune/captures.tsv); do
  bash $H/pkt_table.sh "$n" "$(awk -F'\t' -v n=$n '$1==n{print $2}' ~/experiments/kitsune/captures.tsv)"; done
# ET Open: rules.emergingthreats.net/open/suricata-7.0.17/emerging.rules.tar.gz -> ~/experiments/kitsune/et/
#   tar xzf ...; cat rules/*.rules | grep '^alert' > enabled.rules
bash $H/build_mmt.sh                  # compile mmt-rules/*.xml into the MMT run dir
PAR=3 bash $H/run_all.sh              # snort suricata mmt et-suricata, full captures
bash $H/score_all.sh                  # scores.csv, detection.csv
bash $H/repair.sh && CAPS=~/experiments/kitsune/captures-repaired.tsv OUT_SUFFIX=-repaired \
  bash $H/run_all.sh snort suricata et-suricata && bash $H/score_all.sh --out out-repaired --rulesets snort,suricata,et-suricata
python3 $H/profile.py > attack_profile.tsv   # post-hoc only
# public rulesets (§4.5): download into ~/experiments/kitsune/public/ as in evidence/public/README.md, then
PAR=3 bash $H/run_all.sh comm-snort snort-inspectors suricata-events hunting-suricata pt-suricata && bash $H/score_all.sh
bash $H/posthoc.sh > posthoc.txt              # post-hoc only; also writes cut_frames.tsv
```

## 8. Bundle

| Path | Contents |
|---|---|
| `mmt-rules/`, `rules/`, `rules-suricata/` | The generated rules |
| `rulegen/{mmt,snort,suricata}.md` | Per-engine generation notes: signals, sources, thresholds, lab results, unattended questions |
| `lab/{mmt,snort,suricata}/` | Lab generators and test pcaps (all < 1 MB, 200-byte snap; none from Kitsune) |
| `evidence/scripts/` | The harness |
| `evidence/captures.tsv` | Per-capture metadata and split |
| `evidence/scores.csv`, `evidence/detection.csv` | Main run |
| `evidence/*-repaired.*` | The truncation-repaired run |
| `evidence/runs/<ruleset>/<capture>/` | `counts.tsv`, `tuples.tsv.gz`, a 50-line `sample.txt` and `status` per replay (`runs-repaired/` likewise) |
| `evidence/et-open/` | ET Open ruleset id, sha256, load log |
| `evidence/public/README.md` | The five other public rulesets of §4.5: sources, hashes, what was run and what was not |
| `evidence/attack_profile.tsv`, `evidence/posthoc.txt` | Post-hoc label analysis |
| `evidence/cut_frames.tsv` | Frames cut to the 200-byte snap, first 300k packets per capture |

No pcap or dataset CSV from Kitsune is committed. The only pcaps in the bundle are the writers' crafted or lab traces in `lab/` (each under 1 MB, with generator and provenance), as in the other example bundles.

**Citation.** Y. Mirsky, T. Doitshman, Y. Elovici, A. Shabtai, "Kitsune: An Ensemble of Autoencoders for
Online Network Intrusion Detection", NDSS 2018. Dataset: UCI Machine Learning Repository,
DOI 10.24432/C5D90Q, CC BY 4.0.
