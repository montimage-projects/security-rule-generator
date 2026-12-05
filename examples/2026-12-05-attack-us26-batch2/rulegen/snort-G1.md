# snort-G1 — issue #91 batch 2, group G1 (Snort 3), blind rule writing

**Engine:** Snort 3.7.3.0 (image `snort-rule-generator/snort:3.7.3.0` 7a0cabd7a93c, arm64).
**Skill:** snort-rule-generator v1.9.0, run **unattended** (every gate took the recommended answer; no push, PR, issue, commit, or git-state change to the checkout).
**cyberlab:** v1.8.0 @ 123cef8 (local checkout). **Lab tools image:** cyberlab/tools:local (TShark 4.2.5, tcpdump 4.99.4).
**Where:** everything ran on the DGX (`dgx-spark-remote`) under `~/experiments/attack-us26-b2/rulegen/snort-G1/`. Nothing ran on the Mac. cyberlab session id `snort-G1`. At most 3 of my own containers at once (victim + capture + generator per lab); labs run strictly one at a time and are torn down after each run; the two generator images I built were removed at the end.
**Date:** 2026-12-05.

## Result
**14 rules written, all RESULT PASS on cyberlab lab captures. All 16 group-G1 captures covered** (15 by a dedicated rule; the LAND capture by the window-512 SYN rule). No capture left with "no network signal". sid range used: 1091101–1091141, rev 1.

## Fairness statement
- **Given (all I was told):** the 16 capture names and their one-line metadata (technique id, tactic Impact, attack name, protocol, tool) from Attack_pcaps.csv.
- **Looked at:** ATT&CK pages fetched this run with `fetch_intel.py` (T1498, T1498.001, T1498.002, T1499, T1499.001, T1499.002, T1499.003); tool source/docs (hping3 antirez/hping; LOIC NewEraCracker; slowhttptest shekyan; slowloris.pl llaera; GoldenEye jseidl; HULK grafov; DHCPig kamorin; nping nmap; Metasploit synflood rapid7; dnsdrdos nullsecurity via the rodarima/lsi mirror); RFC 864 and RFC 2131 (named, not re-fetched this run); ET Open 11346 `emerging-all.rules`, fetched this run from `rules.emergingthreats.net/open/snort-2.9.0/` into my work dir and grepped for each tool's strings (detection-source search). Every ATT&CK id in a References line was confirmed by a page fetched this run.
- **Not touched:** no `~/datasets/`, no `~/experiments/attack-us26-b2/repro`, no CSE-CIC-IDS2018 data, no flow labels, no paper per-technique tables, no pilot `report.md`/`evidence/`/`rulegen/`. All detection evidence is from cyberlab lab traffic I generated. The ET tarballs under `~/experiments/attack-us26-b2/repro/` were NOT used; ET Open was fetched from its public URL.

## Evidence provenance
All traces are **cyberlab lab captures** from real tools, except three honestly-labelled source-faithful emulators: HULK (python3 port of hulk.py; the original is python2), the DHCP DISCOVER flood (scapy emulator of DHCPig's pig.py packet), the Metasploit SYN flood (scapy emulator of synflood.rb), and LOIC (a Windows GUI tool — emulator of its documented UDP wire behaviour carrying the real default message). Two labs (copied under `lab/snort/G1/`):
- `hping3-dos/` — python victim + tcpdump + hping3/nping/dnsdrdos/scapy generator (NET_RAW), TEST-NET 203.0.113.0/28.
- `http-dos/` — nginx:1.27-alpine victim + tcpdump + slowhttptest/slowloris.pl/GoldenEye/HULK generator, TEST-NET 203.0.113.16/28.
Tool versions (generator image, Debian 12): hping3 3.a2.ds2-10, nmap/nping 7.93, slowhttptest 1.8.2, yersinia 0.8.2, perl 5.36. Per-trace provenance + SHA256 in each `out/*.provenance.json` and `out/verify.json`; included pcaps (<1 MB) have a `SHA256SUMS`.

## Per-technique results
`test_rule.sh` RESULT PASS for all (prelint, rule, lint, provenance lab-capture, runtime, attack >=1 alert, benign 0). Replays use Snort `-k none` (see checksum note below).

| Capture | Tool | sid | Rule signal | Lab trace | Attack | Benign | Gate |
|---|---|---|---|---|---|---|---|
| T1498.001-…-UDP | hping3/Caldera | 1091101 | UDP `dsize:0`, by_src 200/1s | hping3-dos/udp.pcap | 1301 | 0 | PASS |
| T1498.001-…-UDP1 | LOIC | 1091102 | UDP content "U dun goofed", by_src 3/5s | hping3-dos/loic_udp.pcap | 1597 | 0 | PASS |
| T1498.001-…-UDP2 | LOIC | 1091102 | (same rule as UDP1) | hping3-dos/loic_udp.pcap | 1597 | 0 | PASS |
| T1498.002-…-DNS | dnsdrdos | 1091112 | UDP/53 fixed 28-byte google.com A query, by_src 50/1s | hping3-dos/dns.pcap | 1550 | 0 | PASS |
| T1498.002-…-Chargen | hping3 (Fraggle) | 1091110 | UDP dport 19, by_dst 100/1s | hping3-dos/chargen.pcap | 1100 | 0 | PASS |
| T1498.002-…-ICMP | hping3 (Smurf) | 1091111 | ICMP `itype:8; dsize:0`, by_dst 300/1s | hping3-dos/icmp.pcap | 900 | 0 | PASS |
| T1499.001-…-TCP1 | Metasploit | 1091121 | SYN, `window:<4097; ttl:>127`, by_dst 300/1s | hping3-dos/metasploit.pcap | 1114 | 0 | PASS |
| T1499.001-…-TCP2 | hping3 (spoofed SYN) | 1091120 | `flags:S; window:512`, by_dst 300/1s | hping3-dos/syn.pcap | 1700 | 0 | PASS |
| T1499.001-…-TCP3 | hping3 (LAND) | 1091120 | covered by 1091120 (+ decoder 116:151) | hping3-dos/land.pcap | 1200 | 0 | PASS (covered) |
| T1499.002-…-TCP3 | slowhttptest | 1091130 | content "Referer: TESTING_PURPOSES_ONLY" | http-dos/slowhttptest.pcap | 204 | 0 | PASS |
| T1499.002-…-TCP4 | Slowloris | 1091131 | content ".NET CLR 2.0.503l3" (typo UA) | http-dos/slowloris.pcap | 150 | 0 | PASS |
| T1499.002-…-DHCP | DHCPig/yersinia | 1091132 | UDP/67 content `63 82 53 63 35 01 01`, by_dst 50/1s | hping3-dos/dhcp.pcap | 950 | 0 | PASS |
| T1499.002-…-TCP1 | hping3 (SYN-ACK refl.) | 1091133 | `flags:SA; window:512`, by_dst 300/1s | hping3-dos/synack.pcap | 1700 | 0 | PASS |
| T1499.002-…-TCP2 | nping/ettercap/netwox | 1091134 | `flags:R`, by_dst 200/1s | hping3-dos/rst.pcap | 1300 | 0 | PASS |
| T1499.003-…-HTTP1 | GoldenEye | 1091140 | content "application/x-url-encoded", by_dst 20/2s | http-dos/goldeneye.pcap | 7111 | 0 | PASS |
| T1499.003-…-HTTP2 | HULK | 1091141 | content fixed Accept-Charset, by_dst 20/2s | http-dos/hulk.pcap | 18938 | 0 | PASS |

**Extra false-positive evidence (non-gating):**
- GoldenEye rule 1091140 on hulk.pcap = 0; HULK rule 1091141 on goldeneye.pcap = 0.
- Metasploit rule 1091121 on hping3 syn.pcap = 0 (window 512 / TTL 64 ≠ its signal); on benign_burst.pcap = 0.
- A `benign_burst.pcap` trace (300 rapid normal GETs + 300 closed-port connects → RST+ACK) is silent on the SYN-flood (1091120), SYN-ACK (1091133) and reset-flood (1091134) rules — the rules the missing default benign-noise set would have exercised.
- dnsdrdos rule 1091112 on dns_benign.pcap (real `dig` A lookups, EDNS) = 0.

## No-signal list
None. Every G1 capture has a network-visible signal this engine can match. The only capture without its own rule is LAND (T1499.001-TCP3): a Snort text rule cannot test `ip.src == ip.dst`, but hping3's LAND SYNs carry window 512 so sid 1091120 fires on them (verified 1200 alerts), and Snort's built-in decoder rule 116:151 "same src/dst IP" also flags them.

## Checksum mode (important for the benchmark)
Capture profiles (`test_rule.sh --profiles rule-test`, checksum-bad + pcapng, for 1091120/1091130/1091131) show:
- The **http-dos lab captures carry NIC-offload (bad) TCP checksums** (veth capture). Under Snort's default `-k all` these packets are skipped and the HTTP rules give 0 alerts; under `-k none` they fire (204/150). The hping3-lab originals have valid checksums and fire under either mode.
- pcapng format replay is identical to pcap; the dataset's pcapng format is not a problem.
- **Therefore every replay here uses `-k none`, and the benchmark must replay these rules with `checksum_mode: none`** (standard for IDS replay of captured/offloaded traffic). Reported as a `NOTE profile default(-k all)` on the HTTP rules.

## Exact test commands (on the DGX)
```bash
. ~/experiments/attack-us26-b2/bin/env.sh
CLB=$CYBERLAB_DIR/skills/cyberlab/scripts ; R=~/experiments/attack-us26-b2/rulegen/snort-G1/repo
CYBERLAB_TIMEOUT=150 $CLB/cyberlab run $R/labs/hping3-dos <udp|loic_udp|dns|dns_benign|chargen|icmp|syn|land|synack|rst|dhcp|metasploit|benign|benign_burst>
CYBERLAB_TIMEOUT=60  $CLB/cyberlab run $R/labs/http-dos   <slowhttptest|slowloris|goldeneye|hulk|benign>
S=$SRG/skills/snort-rule-generator/scripts
# gate (example) + capture profiles:
$S/test_rule.sh --rule $R/rules/1091120.hping3_syn_flood_win512.rules --sid 1091120 \
  --attack $R/labs/hping3-dos/out/syn.pcap --benign $R/labs/hping3-dos/out/benign.pcap \
  --extra $R/labs/hping3-dos/out/land.pcap --profiles rule-test --cyberlab $CLB
$S/snort.sh lint --rules <dir with all 16 .rules>   # PASS, no duplicate sid across all batch-2 writers
```

## Residual risks / evasions
- **Rate-gated flood rules (1091101/1091110/1091111/1091120/1091121/1091132/1091133/1091134, and 1091112/1091140/1091141):** an attacker who stays below the per-window threshold, or spreads across many src/dst tuples, evades the detection_filter. Thresholds were chosen conservatively (high counts, short windows) and are NOT tuned on any benchmark traffic.
- **window:512 (1091120/1091133):** evaded with a non-default window (`hping3 -w`); it is hping3's fingerprint, not a SYN-flood invariant. It catches LAND as a side effect.
- **Metasploit rule (1091121) `window:<4097; ttl:>127`:** a client with a small initial window and TTL>=128 at >300/s could in principle match; rare in practice, but it is a weaker signal than the content rules because Metasploit deliberately randomizes. Does not overlap 1091120 (TTL 64) on the lab traces.
- **Content-signature rules (1091102/1091112/1091130/1091131/1091140/1091141):** evaded if the attacker overrides the tool's default string (LOIC message, dnsdrdos domain, slowhttptest referer, slowloris UA, GoldenEye content-type, HULK Accept-Charset). They detect each named tool's out-of-the-box behaviour, not every slow/flood attack.
- **dnsdrdos (1091112):** keys the query leg (fixed 28-byte google.com A question). An attacker who randomizes the reflected domain or adds EDNS evades it; the victim-side response flood is not keyed (needs state).
- **Slow-HTTP rules:** matched on the client→server stream (`flow:to_server,established`), so they fire on the first partial request during the held-open attack (verified: 204/150 alerts on traces captured mid-attack). A client that never sends the tool's fixed header evades them.
- **1091101 `dsize:0`:** a UDP flood with any payload evades it (but is then not hping3's default shape).
- **1091134 `flags:R` (exact):** a reset attack using RST+ACK (rather than bare RST) evades it; chosen so ordinary connection aborts (RST+ACK) do not false-positive (verified on benign_burst).

## Limitations / honesty
- **Default benign-noise set not attached:** the shared `benign-noise` lab needs ~15 concurrent containers, over my 3-container cap on the shared host (skill degraded case). FP evidence is from each lab's `benign.pcap`, the `benign_burst.pcap` probe, the `dns_benign.pcap` probe and the sibling-attack cross-checks; the full default-benign-set check is UNTESTED.
- **Capture profiles** were run for a representative rule per lab/signal class (1091120 raw-flood, 1091130/1091131 slow-HTTP), not all 14; the checksum/pcapng behaviour is a property of the capture path, shared within a lab.
- **Step 7 (register_test.sh / regression.sh)** was not run (blind-writer scope: rules + evidence only; no git-state change to the checkout).
- **goldeneye.pcap (63 MB) and hulk.pcap (41 MB)** exceed the 1 MB copy limit and are not under `lab/`; their provenance + verify entries are. All other lab pcaps (<1 MB) are included with SHA256SUMS.
- **yersinia DHCP option order** (DISCOVER message-type first) was taken from source (pig.py and yersinia dhcp.c), not confirmed by running yersinia; the DHCP rule was tested on the DHCPig-faithful emulator capture.
- **License flag for the user:** `dnsdrdos.c` is redistributed in the generator image's build context; BlackArch lists its license as `custom:unknown`. Kept only as lab-generator source; flag before any wider redistribution.
