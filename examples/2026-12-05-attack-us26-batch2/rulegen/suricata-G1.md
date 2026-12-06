# suricata-G1 - issue #91 batch 2 (ATT&CK US26) rule-generation bundle

- **Engine:** Suricata 7.0.17 (image jasonish/suricata:7.0.17@sha256:6f915ca6…, id 0b51818c4e0a), via skills/suricata-rule-generator/scripts (pinned, Docker-only).
- **Skill:** suricata-rule-generator v1.9.0, run **unattended** (every confirm/approve gate took the recommended answer; no PR, no commit, no push, no git state change to the checkout).
- **Where:** all builds, cyberlab labs and tests ran on the DGX (dgx-spark-remote, Ubuntu arm64) under ~/experiments/attack-us26-b2/rulegen/suricata-G1/. Nothing ran on the Mac. cyberlab commit 123cef8, session id suricata-G1.
- **Date:** 2026-12-05.

## Fairness statement
- **Given:** only the technique ids and the one-line Attack_pcaps.csv metadata for group G1 (16 entries), plus the engine recipe/env from the setup agent.
- **Looked at:** ATT&CK technique pages (fetch_intel.py, this run); public tool source/docs (hping3, Metasploit synflood.rb, LOIC, slowhttptest, slowloris, GoldenEye, HULK, dnsdrdos, DHCPig, yersinia); RFCs/field semantics. Traffic was only the cyberlab lab traces generated here + the shared benign-noise set.
- **Not touched:** no file under ~/datasets/, ~/experiments/attack-us26-b2/repro, or any attack-us26* path outside my own work dir and rulegen/; no CSE-CIC-IDS2018 data, no flow labels, no paper per-technique tables. Every ATT&CK id on a References line was confirmed by a page fetched in this run (T1498, T1498.001, T1498.002, T1499, T1499.001, T1499.002, T1499.003).

## Per-technique result

| Technique | sid | Rule shape | Evidence (lab trace) | Attack alerts | Benign alerts | Gate |
|---|---|---|---|---|---|---|
| T1498.001-Network_Denial_of_Service-UDP | 1092101 | udp_flood | raw_floods/udpflood.pcap (324 fr, 66d03249f449c49f…, real tool) | 150 | 0 (lab benign + all attached benign-noise) | PASS |
| T1498.001-Network_Denial_of_Service-UDP1 | 1092102 | loic_udp | loic_udp/udp.pcap (200 fr, c4c91c899bd7f440…, real tool) | 200 | 0 (lab benign + all attached benign-noise) | PASS |
| T1498.001-Network_Denial_of_Service-UDP2 | 1092103 | loic_udp | loic_udp/udp.pcap (200 fr, c4c91c899bd7f440…, real tool) | 200 | 0 (lab benign + all attached benign-noise) | PASS |
| T1498.002-Network_Denial_of_Service-DNS | 1092104 | dns_reflection | dns_reflection/attack.pcap (781 fr, f5fe2a91cfcdc30e…, real tool) | 280 | 0 (lab benign + all attached benign-noise) | PASS |
| T1498.002-Network_Denial_of_Service-Chargen | 1092105 | fraggle_chargen | raw_floods/fraggle.pcap (324 fr, 72c09282966d3943…, real tool) | 250 | 0 (lab benign + all attached benign-noise) | PASS |
| T1498.002-Network_Denial_of_Service-ICMP | 1092106 | smurf_icmp | raw_floods/smurf.pcap (624 fr, 5d7e9a99c1e4e0cc…, real tool) | 200 | 0 (lab benign + all attached benign-noise) | PASS |
| T1499.001-Endpoint_Denial_of_Service-TCP1 | 1092107 | syn_flood_msf | raw_floods/msfsyn.pcap (324 fr, eae432ea34a5e884…, emulator) | 200 | 0 (lab benign + all attached benign-noise) | PASS |
| T1499.001-Endpoint_Denial_of_Service-TCP2 | 1092108 | syn_flood_hping | raw_floods/syn.pcap (924 fr, 34d20f018b01f338…, real tool) | 200 | 0 (lab benign + all attached benign-noise) | PASS |
| T1499.001-Endpoint_Denial_of_Service-TCP3 | 1092109 | land_attack | raw_floods/land.pcap (84 fr, 2b79343719278965…, real tool) | 60 | 0 (lab benign + all attached benign-noise) | PASS |
| T1499.002-Endpoint_Denial_of_Service-TCP3 | 1092110 | slowhttptest | http_floods/slowhttptest.pcap (3202 fr, b4399e38f528b3e7…, real tool) | 127 | 0 (lab benign + all attached benign-noise) | PASS |
| T1499.002-Endpoint_Denial_of_Service-TCP4 | 1092111 | slowloris | http_floods/slowloris.pcap (3352 fr, 2a2c789c6515d35f…, real tool) | 110 | 0 (lab benign + all attached benign-noise) | PASS |
| T1499.002-Endpoint_Denial_of_Service-DHCP | 1092112 | dhcp_starvation | dhcp_starvation/attack.pcap (220 fr, 4387cf5ffd27b486…, emulator) | 180 | 0 (lab benign + all attached benign-noise) | PASS |
| T1499.002-Endpoint_Denial_of_Service-TCP1 | 1092113 | synack_reflection | raw_floods/synack.pcap (624 fr, c3d54d61d8fb1f52…, real tool) | 200 | 0 (lab benign + all attached benign-noise) | PASS |
| T1499.002-Endpoint_Denial_of_Service-TCP2 | 1092114 | rst_flood | raw_floods/rst.pcap (324 fr, 0e7ebf52ca5ffda2…, emulator) | 200 | 0 (lab benign + all attached benign-noise) | PASS |
| T1499.003-Endpoint_Denial_of_Service-HTTP1 | 1092115 | goldeneye | http_floods/goldeneye.pcap (321671 fr, 986a7d01edf3adce…, real tool) | 26575 | 0 (lab benign + all attached benign-noise) | PASS |
| T1499.003-Endpoint_Denial_of_Service-HTTP2 | 1092116 | hulk | http_floods/hulk.pcap (122172 fr, 47bb18ea253d5009…, real tool) | >=100 | 0 (lab benign + all attached benign-noise) | PASS |


**Total: 16 rules written, 16 PASS (sids 1092101–1092116, rev:1).** No technique was dropped for lack of a network-visible signal — every G1 entry is a volumetric/behavioural or signature-bearing DoS that Suricata can match on the wire. No-signal list: none.

## How tested (exact commands, run on the DGX)
```
. ~/experiments/attack-us26-b2/bin/env.sh
S=$SRG/skills/suricata-rule-generator/scripts
# per rule (example, sid 1092108 hping3 SYN flood):
$S/test_rule.sh --rule rules/1092108.syn_flood_hping.rules --sid 1092108 \
  --attack labs/raw_floods/out/syn.pcap \
  --benign labs/raw_floods/out/benign.pcap \
  --benign labs/benign-noise/out/{win-keepalive,dns,rdp,smb,internet-scan}.pcap \
  --extra  labs/benign-noise/out/{browser-cdn-burst,tls-retry-reset,tls-retry-reset-nat}.pcap \
  --min-alerts 1 --evidence evidence/test-1092108
```
Each rule was tested against its lab attack trace (fires, counts above), its lab benign trace (0), and the shared benign-noise scenarios (0 on every attached scenario; excluded scenarios passed as --extra per the skill's exclusion table and reported, never gating). Evidence dirs: evidence/test-<sid>/ on the DGX. Labs verified by cyberlab (RESULT PASS, 0 packets dropped).

## Labs (lab/suricata/G1/)
- **raw_floods** - hping3 SYN/SYN-ACK/RST/UDP/Fraggle(UDP19)/Smurf(ICMP)/LAND + Metasploit-style --rand-source SYN, vs an nginx victim; benign HTTP+ping. (sids 1092101,1092105,1092106,1092107,1092108,1092109,1092113,1092114)
- **http_floods** - gkbrk slowloris, shekyan slowhttptest, jseidl GoldenEye, grafov HULK vs nginx; benign GETs. (sids 1092110,1092111,1092115,1092116)
- **loic_udp** - cyberlab loic template (LOIC UDP signature flood). (sids 1092102,1092103)
- **dhcp_starvation** - scapy DISCOVER flood (random chaddr, DHCPig/yersinia-faithful) vs dnsmasq. (sid 1092112)
- **dns_reflection** - dnsdrdos spoofed-source DNS query flood reflected by dnsmasq at the victim. (sid 1092104)
- **benign-noise** - shared false-positive scenario set (8 scenarios).

Generator images: lab/suricata/G1/images/dosgen (debian:bookworm-slim + hping3 3.a2.ds2 / nmap-nping 7.93 / slowhttptest 1.8.2 / yersinia 0.8.2 / python2.7.18 + scapy 2.4.5 / python3-scapy 2.5.0; plus pinned-commit slowloris, GoldenEye, HULK, dnsdrdos, DHCPig; tools.SHA256SUMS), dnsmasq (dnsmasq 2.90). Test pcaps < 1 MB are committed with SHA256SUMS; goldeneye.pcap (61 MB) and hulk.pcap (22 MB) are omitted (too large) - regenerate with the committed lab.

## Residual risks and evasions
- **Volumetric rate rules** (udp_flood 1092101, dns_reflection 1092104, smurf 1092106, SYN floods 1092107/1092108, synack_reflection 1092113, rst_flood 1092114, HTTP floods 1092115/1092116): detection_filter by_dst thresholds (50–150 / 2–5 s) were chosen from tool intensity, **not** tuned on the evaluation captures. A genuinely busy benign server can exceed them (inherent to volumetric DoS). This is the main FPR exposure on CSE-CIC-IDS2018 benign traffic; thresholds trade recall vs FPR and can be raised if the benchmark shows FP. The attached benign-noise set (browser bursts, TLS retries, scans, keep-alives) produced **0** alerts at these thresholds.
- **synack_reflection (1092113)**: normal servers send many SYN-ACKs; the rule assumes inbound SYN-ACK to a host that did not initiate (reflection). Highest FPR risk of the set; browser-cdn-burst / tls-retry-reset were excluded and reported.
- **Smurf (1092106)**: keyed on ICMP echo-request (itype 8) flood - what the lab emits; a real Smurf *victim* capture shows echo-**replies** (itype 0). A companion itype:0 by_dst rule would cover the reflected direction (not added here to keep one rule per entry).
- **Signature/structure rules** (LOIC 1092102/1092103, slowhttptest 1092110, slowloris 1092111, Fraggle 1092105, DHCP 1092112, LAND 1092109): low FP. Evasions: LOIC payload message is configurable (a non-default message evades 1092102/03); slowhttptest's Referer and slowloris's "X-a:" header are defaults and can be changed; LAND sameip is deterministic and unevadable while the spoof holds; DHCP content keys on the magic cookie + option-53 discover (stable), rate-gated.
- **Emulator caveats**: T1499.001-TCP1 (Metasploit) tested with hping3 --rand-source (source-faithful SYN-flood emulator; the MSF module was not run); T1499.002-TCP2 (ettercap/netwox/nping) tested with hping3 -R; T1499.002-DHCP tested with a scapy DISCOVER flood (DHCPig pig.py legacy rate was too low and yersinia needs a tty in-image). All reproduce the detected wire behaviour; noted per rule's Evidence line.
- **Not run against the dataset**: these rules were never evaluated on US26/CIC-IDS2018; any such run is post-hoc and out of scope for this fairness-constrained writing task.
