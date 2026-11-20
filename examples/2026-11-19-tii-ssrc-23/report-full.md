# TII-SSRC-23 Rule Evaluation — Full-Pcap Report

Follow-up to `report.md` (the 300k-packet-slice evaluation). This run replays **all 32
pcaps of the dataset in full** (~26 GB: 24 GB malicious, 2.3 GB benign) through the same
three engines with the same rule sets, and re-scores detection at flow level against the
dataset's own CICFlowMeter labels. It removes the slice approximation entirely: every
number below comes from the complete captures.

## 1. Environment and method

| Component | Version / build |
|---|---|
| Host | `lg-montimage` (Ubuntu, x86_64, 16 cores, 31 GB), all experiments remote |
| MMT-Security | 1.2.20 (`a78a4fd`), built from `main` |
| MMT-DPI | 1.10.3 (`fdaaed7b`), `LD_LIBRARY_PATH=~/mmt-latest/dpi/lib` |
| Snort | 3.7.3.0, Docker `snort-rule-generator/snort:3.7.3.0` (`d3fd490660a5`), via `snort.sh replay` |
| Suricata | 7.0.17, Docker `jasonish/suricata@6f915ca62512`, via `suricata.sh replay` |
| Dataset | `~/datasets/tii-ssrc-23/pcap/{benign,malicious}/` — 32 pcaps, 26 GB, ~43.6M packets (Snort and Suricata analyse the identical total, 43 554 676) |

**Rules:** unchanged from the slice run — 21 Snort (sids 1000001–1000021), 21 Suricata
(same sids), 20 MMT XML (property ids 230–249).

**Pipeline** (`evidence-full/scripts/`): `run_all.sh` runs three parallel lanes
(Snort `-P4`, Suricata `-P2`, MMT `-P4`) over all pcaps, big-first. Because a full DoS
pcap can produce ~4M alerts (~1.5 GB of alert JSON), raw alert logs are **stream-aggregated
and discarded** after each replay: `agg_ids.py`/`agg_mmt.py` keep per-sid counts
(`counts.tsv`), per-(sid, 5-tuple) counts (`tuples.tsv`), and a 50-line sample
(`sample.txt`). Engine logs and per-job status (`rc`, analyzed packets, wall seconds) are
kept. Wall time for the whole matrix: ~5 min (Snort 1 123 s, Suricata 621 s, MMT 339 s
CPU across lanes); all 96 replays exited rc=0, no MMT crashes (two occurred in the slice
run). Packet totals were verified against `capinfos` (e.g. `syn_tcp_dos`: 3 839 202 packets,
both engines analyzed all).

**Flow-level scoring** (`score_full.py`, `flow_matrix_full.csv`): same method as the
slice run — `labels.tsv` (8 656 767 CICFlowMeter flow labels) joined against the set of
5-tuples observed in each pcap; an engine "detects" a flow iff it raised ≥1 alert
attributable to it (Snort/Suricata: exact or reversed tuple; MMT: deepest key it
supports — tuple → `(src,dst,proto)` → `(src,dst)`). **951 756 distinct labelled tuples
in scope** of 1 751 790 tuples observed in the captures — i.e. 2 443 874 scored
flow-instances, a labelled tuple counted once per capture where it appears (vs ~280k
flow-instances on slices). Two scoring refinements vs the slice run:

- Non-TCP/UDP packets are normalized to CICFlowMeter's proto-0 key `src-dst-0-0-0`
  (extraction *and* alert matching). This makes MAC-flood, ICMP-flood, GRE-outer and
  SCTP/ICMP-scan flows scorable — the slice extraction silently dropped them
  (`icmp_dos.tuples` was empty; GRE outer tuples missing).
- DNS/UDP app-decoded tcpdump lines (`IP a.b.c.d.p > e.f.g.h.53: ANY? ...`) now parse as
  proto 17 — the slice pipeline emitted `ip.port-ip.port-0-0-0` garbage and
  `bruteforce_dns` was unscored.

## 2. Coverage matrix (full pcaps)

`✓` = rule fires on the attack pcap (count); `✗` = nothing; `—` = signature not exercised.

| Paper category | pcap | Snort | Suricata | MMT |
|---|---|---|---|---|
| DoS ACK flood | ack_tcp_dos | ✓ 1000002 ×1 737 749 (+1000006, +1000010) | ✓ 1000002 ×1 884 077 (+1000010) | ✓ 230 ×570 |
| DoS CWR flood | cwr_tcp_dos | ✓ 1000002 ×1 692 213 | ✓ 1000002 ×1 683 862 | ✓ 230 ×562 |
| DoS ECN flood | ecn_tcp_dos | ✓ 1000002 ×1 673 558 | ✓ 1000002 ×1 665 216 | ✓ 230 ×572 |
| DoS FIN flood | fin_tcp_dos | ✓ 1000002 +1000010 ×1.76M | ✓ 1000002 +1000010 ×1.76M | ✓ 230 ×519 |
| DoS PSH flood | psh_tcp_dos | ✓ 1000002 ×1 830 659 | ✓ 1000002 ×1 982 047 | ✓ 230 ×568 |
| DoS RST flood | rst_tcp_dos | ✓ 1000002 ×2 312 868 | ✓ 1000002 ×2 319 638 | ✓ 230 ×550 |
| DoS SYN flood | syn_tcp_dos | ✓ 1000001 ×1.80M +1000002 ×1.67M | ✓ 1000001 ×1.79M +1000002 ×1.80M | ✓ 230 ×555 +233 ×525 |
| DoS URG flood | urg_tcp_dos | ✓ 1000002 ×1 759 279 | ✓ 1000002 ×1 750 740 | ✓ 230 ×567 |
| DoS UDP flood | udp_dos | ✓ 1000003 ×1 227 620 | ✓ 1000003 ×350 225 | ✓ 231 ×260 |
| DoS ICMP flood | icmp_dos | ✓ 1000004 ×683 502 | ✓ 1000004 ×678 846 | ✓ 232 ×173 |
| DoS HTTP flood | http_dos | ✓ 6 sids, ~566k total | ✓ 4 sids, ~130k total | ✓ 233+234+238+242 |
| DoS MAC flood | mac_dos | ✓ 1000006 ×318 | ✓ 1000006 ×1 689 | ✓ 246 ×129 |
| Bruteforce DNS | bruteforce_dns | ✓ 1000017 ×26 854 | ✓ 1000017 ×19 850 | ✓ 243 ×70 |
| Bruteforce FTP | bruteforce_ftp | ✓ 1000014 ×3 464 | ✓ 1000014 ×2 844 | ✓ 240 ×3 446 |
| Bruteforce HTTP | bruteforce_http | ✓ 1000016 ×15 411 (+1000005) | ✓ 1000016 ×15 336 (+1000005) | ✓ 242 ×15 446 (+234) |
| Bruteforce SSH | bruteforce_ssh | ✓ 1000013 ×1 660 | ✓ 1000013 ×1 261 | ✓ 239 ×1 642 |
| Bruteforce Telnet | bruteforce_telnet | ✓ 1000015 ×2 240 | ✓ 1000015 ×1 495 | ✓ 241 ×2 220 |
| Info-gathering | information_gathering | ✓ 10 sids (SYN/XMAS/NULL/FIN/port-scan +1000006) | ✓ 9 sids — the same functional set, 1000006 silent | ✓ 7 props (233,235,236,238,239,240,241) |
| Mirai DDoS ACK | mirai_ddos_ack | ~ 1000006 ×7 840 (macof approx) | ✗ | ✗ |
| Mirai DDoS DNS | mirai_ddos_dns | ✓ 1000017 ×208 498 | ✓ 1000017 ×122 100 | ✓ 243 ×33 |
| Mirai DDoS GREETH | mirai_ddos_greeth | ~ 1000006 only | ✓ 1000018 ×6 544 | ✓ 244 ×32 |
| Mirai DDoS GREIP | mirai_ddos_greip | ~ 1000006 only | ✓ 1000018 ×3 673 | ✓ 244 ×33 |
| Mirai DDoS HTTP | mirai_ddos_http | ✓ 5 sids, ~46k total | ✓ 3 sids, ~7.5k | ✓ 233+234 ×44 |
| Mirai DDoS SYN | mirai_ddos_syn | ✓ 1000019 + 4 sids | ✓ 1000019 +1000001+1000007 | ✓ 233+235+245 ×27 |
| Mirai DDoS UDP | mirai_ddos_udp_udpplain | ~ 1000006 ×255, 1000020 ×40 | ~ 1000020 ×25 | ✗ |
| Mirai scan+bruteforce | mirai_scan_bruteforce | ✓ 1000015 ×73 448 (+1000001+1000007) | ✓ 1000015 ×73 349 (+1000001+1000007) | ✓ 241 ×73 439 (+233) |

Coverage verdict is identical to the slice run: the only functional gaps remain
**Mirai DDoS ACK** (sparse ~0.4 pkt/s C2-like telnet — below honest rate thresholds),
**Mirai DDoS UDP** (flood to random high ports — no distinct-port counting primitive in
Snort/Suricata; MMT's rule stays sub-threshold), and **GRE in Snort** (decapsulated before
rule evaluation — engine limitation).

## 3. Alert volumes, slice → full

Full-pcap replay scales alerts with capture size; MMT incident-level alerts scale with
*duration* (rate-window), not packet count:

| pcap (pkts analyzed) | Snort slice→full | Suricata slice→full | MMT slice→full |
|---|---|---|---|
| syn_tcp_dos (3.84M) | 484k → **4 179 793** | 367k → **3 586 016** | 46 → 1 080 |
| fin_tcp_dos (3.67M) | 526k → 4 089 131 | 451k → 3 513 213 | 21 → 519 |
| ack_tcp_dos (4.08M) | 300k → 2 594 551 | 179k → 1 952 138 | 22 → 570 |
| rst_tcp_dos (3.84M) | 300k → 2 335 258 | 299k → 2 319 638 | 29 → 550 |
| information_gathering (3.96M) | 77k → 3 159 352 | 38k → 758 104 | 46 → 1 720 |
| icmp_dos (1.65M) | 189k → 683 502 | 188k → 678 846 | 22 → 173 |
| udp_dos (1.91M) | 300k → 1 227 620 | 65k → 350 225 | 24 → 260 |
| bruteforce_http (859k) | 171k → 466 298 | 20k → 42 470 | 9 938 → 15 686 |
| http_dos (456k, unchanged) | 566 096 | 129 794 | 20 155 |
| mirai_scan_bruteforce (158k, unchanged) | 345 198 | 200 561 | 73 799 |

Per-packet counts between Snort and Suricata continue to track closely where both fire —
the shared signature logic holds at full scale. Small pcaps (whole-file slices before)
reproduce identical counts (e.g. bruteforce_dns 26 854/19 850/70) — a built-in
consistency check of the new pipeline.

## 4. Benign-traffic behaviour (full captures)

Benign replays: `audio` (108M), `background` (20K), `text` (2.3M), `http` (667M),
`rtp` (760M), `udp` (728M).

| Engine | Alerts on benign pcaps |
|---|---|
| MMT | **0** on every benign pcap (unchanged) |
| Suricata | **0** on every benign pcap (was 3 on the `http` slice — threshold-marginal, now silent) |
| Snort | sid 1000006 ×325 503 + sid 1000010 ×25, all on `http` — the documented `dsize:0` macof approximation FPs on zero-payload ACKs; 0 elsewhere |

At flow level: **284 benign `Video HTTP` flows falsely alerted for Snort** (was 160 on
the slice, scales with capture), **0 for Suricata, 0 for MMT**.

## 5. Flow-level validation against dataset labels (full pcaps)

951 756 labelled flows in scope, incl. proto-0 flows that were previously unscorable.
Per-pcap flow recall (detected / labelled):

| pcap | Snort | Suricata | MMT |
|---|---|---|---|
| 12 DoS pcaps (incl. mac_dos, icmp_dos) | **1.000** | **1.000** | **1.000** |
| bruteforce_dns | 0.997 | 0.931 | **1.000** |
| bruteforce_ftp | 0.998 | 0.840 | **1.000** |
| bruteforce_http | 1.000 | 1.000 | 1.000 |
| bruteforce_ssh | 0.886 | 0.650 | **1.000** |
| bruteforce_telnet | 1.000 | 0.657 | **1.000** |
| information_gathering | 0.998 | **0.422** | **1.000** |
| http_dos | 1.000 | 0.999 | 1.000 |
| mirai_ddos_ack | 0.873 † | 0.000 | 0.000 |
| mirai_ddos_dns | 1.000 | 0.994 | 1.000 |
| mirai_ddos_greeth | 0.163 | 0.082 | 0.082 |
| mirai_ddos_greip | 0.145 | 0.073 | 0.073 |
| mirai_ddos_http | 0.995 | 0.601 | 0.994 |
| mirai_ddos_syn | 0.998 | 0.200 | 0.997 |
| mirai_ddos_udp_udpplain | 0.123 † | 0.025 | 0.000 |
| mirai_scan_bruteforce | 0.975 | 0.677 | 0.967 |

† Snort's Mirai-ACK and Mirai-UDP "detection" is the `dsize:0` macof approximation
incidentally marking sparse ACK/UDP packets — coverage credit, not an honest signature
(sample evidence: `evidence-full/runs/snort-mirai_ddos_ack.sample`).

| Category | Snort | Suricata | MMT |
|---|---|---|---|
| DoS — all 12 subtypes | 1.000 * | 1.000 * | 1.000 * |
| Bruteforce — all 5 | 0.988 | 0.877 | **1.000** |
| Information Gathering | 0.998 †† | 0.422 | **1.000** |
| Mirai — all subtypes | 0.986 | 0.687 | 0.916 |
| Benign FP flows | **284** | 0 | **0** |
| **Overall attack recall** | **0.998** | 0.701 | **0.997** |

\* 4-dp figures: 0.9999 / 0.9999 / 1.0000. Residual misses are the §6 label-reuse rows
(the `DoS HTTP`-labelled tuples inside the IG capture, the ≤2-flow union rows on the
flood captures, MMT's single `rtp` noise row) plus Suricata's 39 real misses on
`http_dos` shown above.

†† Snort's IG figure is the `dsize:0` approximation: sid 1000006 raised 2 393 340 alerts
covering 1 252 879 distinct IG tuples (every zero-payload scan packet). Remove it and
Snort's firing sid set is *identical to Suricata's*, with comparable per-sid counts
(1000007: 267 736 vs 266 654; 1000010: 229 095 vs 226 379; 1000008/9, 1000013/14/15,
1000020 — all the same order). Its IG recall advantage over Suricata is the broad macof
rule, not better scan coverage.

**What changed vs the slice run (methodology improvements, same rules):**

- `bruteforce_dns` now scores (DNS tuple-parse fix): recall snort 0.997, suricata 0.931,
  mmt 1.000 on 34 880 labelled flows.
- `mac_dos`/`icmp_dos` now score (proto-0 normalization): 1.000 everywhere. Suricata
  tags truncated macof packets proto-6; the both-ports-0 fallback maps them to
  CICFlowMeter's proto-0 key.
- Suricata `information_gathering` 0.98 → **0.422**: real, not artifact. The full pcap's
  later scan phases (UDP-port scan, SCTP INIT, ping/OS sweep) produce ~694k labelled
  flows its signatures never fire on — sids 1000011/1000012 stayed silent and 1000020
  fired ×4. Snort's apparent 0.998 is the macof-approx artifact above; MMT's
  fan-out/hybrid rules cover every labelled flow (host-pair credit, §method).
- GRE floods now score the *outer* proto-0 flows too: suricata/mmt GRE alerts match the
  GREETH/GREIP proto-0 labels. Recall stays low (0.07–0.16) because most labelled flows
  in those pcaps are the plain C2-telnet/DNS traffic no signature claims.

### 5.1 Attribution specificity (MMT)

An MMT alert reports exactly the attributes its rule's `<event>` extracts — ports are
reported only when the rule requests them. Across the full-run alerts:

| Attribution level the alert supports | Rules | Alerts | Share |
|---|---|---|---|
| Full `dest_port` → exact tuple | 235/238 (scans), 239/240/241 (bruteforce) | ~80 800 | 76 % |
| Proto inferable, `dport=0` (incl. true port-0 floods) | 230–233, 236, 244, 245 | ~3 300 | 3 % |
| IPs only (`proto=0`) → host pair | 234 HTTP flood, 242 phpMyAdmin, 243 DNS, 246 macof | ~35 700 | 21 % |

Re-scoring MMT with **strict matching** (credit only when the alert carries a real
destination port) bounds the effect of generous host-pair credit:

| Matching | MMT attack recall | Notes |
|---|---|---|
| Graduated (tuple → proto → pair) | **0.9966** | Incident-coverage semantics — same convention used for community threshold rules |
| Strict (exact port-bearing tuple only) | 0.0081 | Lower bound; zeroes even port-0 floods where `dport=0` is the *correct* port |

Per-pcap, strict = graduated wherever MMT alerts are per-connection
(`bruteforce_ftp/ssh/telnet` 1.000 both; `mirai_scan_bruteforce` 0.967 both —
the ~80 k port-bearing alerts). All flood/scan/IG cells collapse under strict because
rate-window rules emit one incident alert per window: the alert's tuple describes only
the completing packet, not the window's flows — so per-flow credit *requires* pair-level
attribution (bounded above by the graduated column, below by strict). Time-window-aware
attribution would sit inside the band; for full-capture floods the residual inflation is
negligible, for mixed Mirai captures it is small but non-zero.

**Cross-firing caveat:** prop 242 (phpMyAdmin bruteforce) fired 19 596 alerts on the
`http_dos` flood capture — a request-rate signature reads a flood as rapid logins — and
234 conversely fired 240 alerts on `bruteforce_http`; 239–241 also fired inside
`information_gathering` on ports 21/22/23. Detection-level recall is unaffected (the
credited flows are attack-labelled), but the alerted *mechanism* can differ from the
labelled attack class.

## 6. Label-noise caveat (newly visible at full scale)

The proto-0 key `192.168.1.70-192.168.1.90-0-0-0` carries ~30 different subtype labels
across the dataset (every port-0 flood + MAC/ICMP floods + scans). Any pcap containing a
non-flowed packet between that pair inherits the union label — e.g. `rtp` records one
missed "DoS ACK|…|IG" flow for every engine. The same reuse appears on normal tuples:
`information_gathering` contains 137 tuples labelled `DoS HTTP`/`DoS HTTP|IG` (the same
5-tuples also exist in `http_dos`, so the union label follows them into the scan capture;
engines detect some of them, hence partial detect/miss splits there), and each TCP-flood
capture carries a ≤2-flow union-label row. These rows are label-reuse noise, not missed
detections; they account for every DoS miss except Suricata's 39 real `http_dos` misses,
and move no recall figure at these volumes.

## 7. Conclusions (vs slice report)

- **All headline results hold at full scale**: DoS 12/12 everywhere; MMT 100% flow
  recall on Bruteforce and Info-gathering with zero benign alerts; the three documented
  gaps (Mirai ACK, Mirai UDP, Snort GRE) are unchanged.
- **Suricata** is the weakest engine on this ruleset at full scale: 0.701 overall attack
  recall — its threshold-style signatures under-fire on distributed bruteforce
  (0.65–0.93), mirai burst traffic (SYN 0.20, HTTP 0.60, scan-bruteforce 0.68) and the
  non-TCP scan phases (IG 0.42).
- **Snort** matches MMT on aggregate recall (0.998 vs 0.997) only via the documented
  `dsize:0` approximation, which is also its sole FP source (284 benign flows on `http`,
  ~325k packet alerts).
- **MMT** remains incident-level on the packet floods (≤~1.1k alerts per
  multi-million-packet capture; per-request signatures like `http_dos` still alert per
  event) and is the only engine with zero false positives and near-total recall
  (0.997 overall) on a ruleset of 20 properties. That recall carries the §5.1
  attribution caveat for its incident-level rules — strict-tuple matching is the
  lower bound (0.008) and pair-level the upper bound (0.997); per-connection alerts
  (bruteforce, mirai-scan) score identically under both.

## 8. Limitations

- MMT incident-level rules (floods/scans/IG) require host-pair flow credit: 79 % of
  alerts carry exact ports (strict recall = graduated there), 21 % are pair-level by
  construction — reported recall sits in the [strict, graduated] band (§5.1).
- Alert logs are not retained (stream-aggregated to counts/tuples/samples); per-packet
  forensic queries would need a re-run.
- Snort's `dsize:0` macof approximation remains a known-FP signature — its detections on
  ACK/IG/Mirai-ACK/UDP traffic are counted as coverage but flagged as approximation.
- Proto-0 (unflowed) keys collide across captures (§6) — scored once under union labels.
- CICFlowMeter label noise propagates (e.g. Mirai-ACK's C2-like content).

## 9. Community-ruleset comparison

To check whether public rules already cover this attack set, the **ET Open** ruleset
(Suricata) and **Snort community rules** were searched for signatures matching every
attack category, curated, lint-clean, and replayed over the same 32 full pcaps and the
same flow-level scorer.

**Curated subsets** (`evidence-full/community/`): 38 ET rules + 6 Snort-community
rules. Notable: all ET NMAP scan signatures ship **disabled** (`#alert`) in ET Open —
they were enabled for the test. Three `busybox` Mirai-bruteforce rules were dropped
because their `flowbits` setter is a separate IRC/telnet family. Snort-community rules
are Snort-2-era — 7 of 13 failed Snort 3 lint (`depth`, `offset`, `fast_pattern:only`
unsupported) and were dropped, leaving: ICMP address-mask ×4, `synscan portscan`
(`flags:SF`), `L3retriever HTTP Probe`.

**Alert counts over full pcaps:**

| pcap | Community rules that fired |
|---|---|
| bruteforce_telnet | GPL TELNET Bad Login ×2 329; Unusually-fast Telnet in/out ×116 |
| bruteforce_ssh | ET SCAN SSH Scan in/out ×416 |
| bruteforce_ftp | ET SCAN FTP Brute-Force response ×41 |
| information_gathering | NMAP -sA / -sS w1024 / OS-probe / SSH-scan sids ×46 |
| mirai_scan_bruteforce | Unusually-fast Telnet in/out ×30 |
| syn_tcp_dos | ET DOS Tsunami SYN Flood ×4 |
| all other 26 pcaps (incl. all benign) | **0 alerts** |

**Flow-level recall** (two attributions: *strict* = exact alerted tuple; *pair* =
alert attributes to all flows on the host pair — the analyst-level reading of
incident-style alerts):

| Subtype | ours-sno | comm-sno | ours-sur | comm-sur strict | comm-sur pair | ours-mmt |
|---|---|---|---|---|---|---|
| Bruteforce DNS | 1.00 | 0 | 0.93 | 0 | 0 | 1.00 |
| Bruteforce FTP | 1.00 | 0 | 0.84 | 0.01 | **1.00** | 1.00 |
| Bruteforce HTTP | 1.00 | 0 | 1.00 | 0 | 0.01 | 1.00 |
| Bruteforce SSH | 0.89 | 0 | 0.65 | 0.21 | **1.00** | 1.00 |
| Bruteforce Telnet | 1.00 | 0 | 0.66 | **1.00** | **1.00** | 1.00 |
| Information Gathering | 1.00 | 0 | 0.42 | 0.00 | **1.00** | 1.00 |
| Mirai Scan Bruteforce | 0.98 | 0 | 0.68 | 0 | 0.97 | 0.98 |
| DoS SYN | 1.00 | 0 | 1.00 | 0 | 0.14 | 1.00 |
| DoS UDP / HTTP / flag floods | 1.00 | 0 | ~1.00 | 0 | 0 | 1.00 |
| DoS ICMP / MAC | 1.00 | 0 | 1.00 | 0 | 0 | 1.00 |
| Mirai DDoS (all) | 0.17–1.00 | 0 | 0.002–0.99 | 0 | 0 | 0.008–1.00 |
| Benign FP flows | 284 | 0 | 0 | 0 | **0** | 0 |

**Findings:**

1. **Generic volumetric DoS is essentially absent from public rules.** All 12 flag/
   UDP/ICMP/HTTP/MAC flood categories score exactly 0 under every attribution — ET's
   DoS coverage is named-campaign signatures (Tsunami, NTP amplification, WordPress
   pingback), not flag/rate anomalies. The single flood hit (Tsunami SYN ×4) is a
   specific-pattern rule catching a corner of the SYN flood.
2. **Recon + login bruteforce are well covered** — and cleanly: ET detects telnet/ssh/
   ftp bruteforce and port scans with **zero benign FPs** even under generous pair
   attribution. On its covered classes, community quality is as good as ours.
3. **Community rules report incidents, not packets** (`threshold: count 1` per 60 s):
   strict-tuple recall understates them (46 scan alerts → ~0/39k flows); pair
   attribution is the fairer read and matches how MMT incidents were scored.
4. **Mirai coverage is C2/exploit-centric**: Mirai-tagged ET rules look for payload
   URIs, CnC domains, and busybox shells — none present in the flood captures → 0.
5. **Snort's public corpus is thin and stale**: community rules are Snort-2 syntax
   (several won't parse in Snort 3), `flags:SF` synscan never matches the dataset's
   SYN-only probes, and real portscan detection lives in the `sfPortscan`
   preprocessor, not rules — outside this comparison by design.
6. Net: on the classes public rules cover, community ≈ our rules (and both beat the
   paper's ML on FPs); on the flood core of this dataset, **public rules detect
   nothing** — the dataset's attack distribution (synthetic hping3 floods) is simply
   outside what ET/community authors write signatures for.

## 10. Reproduction

```bash
# on lg-montimage; rules: {rules,rules-suricata,mmt-rules} as in report.md §9
E=~/workspace/montimage-projects/security-rule-generator-tii/experiments/tii-ssrc-23
$E/full/bin/run_all.sh        # 96 replays, 3 lanes (snort -P4, suricata -P2, mmt -P4)
$E/full/bin/mk_tuples.sh <name> <pcap>     # per-pcap observed-tuple extraction
python3 $E/full/bin/matrix.py              # results_full_matrix.csv + run_stats.csv
python3 $E/full/bin/score_full.py          # flow_matrix_full.csv vs labels.tsv
```

Artifacts: `evidence-full/results_full_matrix.csv` (167 rows), `flow_matrix_full.csv`
(999 rows), `run_stats.csv` (96 jobs), `missed_flows_full.txt`, `runs/` per-job
counts/samples/status, `scripts/` the harness. Raw `out/` tree and `tuples/` remain on
lg-montimage under `$E/full/`.
