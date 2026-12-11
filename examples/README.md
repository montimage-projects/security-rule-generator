# Examples

Example runs of the skills in this repo (experiment bundles). One dated
folder per run:

```
examples/YYYY-MM-DD-<short-name>/
```

Each bundle contains:

| Path | Contents |
|---|---|
| `brief.md` | Intake: target, intent, thresholds, authorizations, assumptions |
| `research.md` | Sources, network-observable indicators, evidence plan |
| `report.md` | Final result, checks, artifacts, limits, decision |
| `rules/` | Generated rule XML (`<id>.<short_name>.xml`) |
| `check/pcap/` | Evidence pcap registered in mmt-security's `check/` suite |
| `check/expect/` | Expected-alert CSV for the harness |
| `lab/` | Pcap generator and every variant pcap used in testing |
| `regression-*.txt` | Baseline and after-regression failure summaries |

The bundle mirrors the mmt-security tree, so its files can be copied directly
into a checkout:

```bash
cp rules/<id>.<short_name>.xml              <mmt-security>/rules/
cp check/pcap/<id>.<short_name>.pcap        <mmt-security>/check/pcap/
cp check/expect/<id>.<short_name>.csv       <mmt-security>/check/expect/
```

## Runs

Generated rule ids in these bundles continue the **230+ series** (230–249 in
earlier runs, 250–253 in the latest) — they do not restart from the target
checkout's own id space. `skills/mmt-rule-generator/scripts/next_rule_id.sh`
scans the checkout's `rules/` and `check/` for the highest used id; ask it for
the example series explicitly with `next_rule_id.sh --series 230`.

| Date | Run | Result | Rule |
|---|---|---|---|
| 2026-11-16 | [Danfoss StoreView XML auth bypass](2026-11-16-danfoss-storeview-auth-bypass/) | COMPLETE | 230 |
| 2026-11-17 | [Cisco BroadWorks OCI-P XXE (CVE-2026-20320, Operation Snowball)](2026-11-17-broadworks-oci-xxe/) | PARTIAL | 232 |
| 2026-11-17 | [Rule 232 on an OCI-P MMT-DPI plugin (mmt-plugin, catches the split-segment DOCTYPE)](2026-11-17-ocip-plugin-rule231/) | COMPLETE | 232 |
| 2026-11-18 | [E2E rerun of 230 + 232 with skill v1.6.0 (cyberlab)](2026-11-18-e2e-v160-cyberlab-rerun/) — comparison | PARTIAL / PARTIAL | 230, 232 |
| 2026-11-18 | [Suricata: FTP brute force, 5 failed logins in 60 s](2026-11-18-suricata-ftp-bruteforce/) — `suricata-rule-generator` | COMPLETE | Suricata sid 1000001 |
| 2026-11-18 | [Suricata → mmt-security: ET Open sid 2010954, crimscanner User-Agent](2026-11-18-suricata-to-mmt-et-crimscanner-ua/) — `suricata-to-mmt-rule` | COMPLETE | 230 (work clone id) |
| 2026-11-18 | [Snort → mmt-security: community sid 1:42886, HttpBrowser User-Agent](2026-11-18-snort-to-mmt-httpbrowser-ua/) — `snort-to-mmt-rule` | COMPLETE | 230 (work clone id) |
| 2026-11-19 | [phpAfterShell (CVE-2026-126714): PHP session upload-progress trigger](2026-11-19-phpaftershell/) | COMPLETE | 230 |
| 2026-11-19 | [TII-SSRC-23: all attack categories, 3 engines, dataset replay](2026-11-19-tii-ssrc-23/) — `mmt-rule-generator` + `snort-rule-generator` + `suricata-rule-generator` | PARTIAL | mmt 230–249, Snort/Suricata sids 1000001–1000021 |
| 2026-11-20 | [Cisco Expressway CVE-2026-76466 Erlang-RPC RCE](2026-11-20-cisco-expressway-cve-2026-76466/) — `mmt-rule-generator` + `snort-rule-generator` + `suricata-rule-generator` + cyberlab | COMPLETE | mmt 250–253, Snort/Suricata sids 1000001–1000004 |
| 2026-11-24 | [Review of rule 1: false positive on git over SSH (successful logins counted as brute force)](2026-11-24-review-rule1-ssh-bruteforce/) — `mmt-rule-review` | PARTIAL | upstream rule 1 |
| 2026-11-24 | [Review of rule 44: false positive on long-lived HTTPS streams whose handshake the probe missed (TCP ACK scan)](2026-11-24-review-rule44-tcp-ack-scan/) — `mmt-rule-review` | PARTIAL | upstream rule 44 |
| 2026-11-24 | [Review of rule 56: false positive on benign SYN bursts (SYN flood)](2026-11-24-review-rule56-syn-flood/) — `mmt-rule-review` | PARTIAL | upstream rule 56 |
| 2026-11-24 | [Review of rule 77: false negative on the canonical Log4Shell JNDI form](2026-11-24-review-rule77-log4shell-fn/) — `mmt-rule-review` | PARTIAL | upstream rule 77 |
| 2026-11-25 | [Triage of all 94 rules of the montimage-projects/mmt-security fork (static audit, compile gate, coverage map)](2026-11-25-triage-fork-rules/) — `mmt-rule-review` input | 131 hypotheses | fork rules (none changed) |
| 2026-11-25 | [Review of rule 229: false positive on large C-STOREs, offset-0 PDU parse (fork issue #28)](2026-11-25-review-rule229-pdv-pdu-mismatch-fp/) — `mmt-rule-review` | PARTIAL | fork rule 229 |
| 2026-11-25 | [Review of rule 40: false negative on slow and rate-capped nmap SYN scans](2026-11-25-review-rule40-syn-scan-fn/) — `mmt-rule-review` | PARTIAL | fork rule 40 |
| 2026-11-25 | [Review of rule 25: false negative on overlapping fragments with IP ID 0](2026-11-25-review-rule25-frag-ipid0-fn/) — `mmt-rule-review` | PARTIAL | fork rule 25 |
| 2026-11-25 | [Review of rule 214: false positive on every normal A-ABORT](2026-11-25-review-rule214-a-abort-fp/) — `mmt-rule-review` | PARTIAL | fork rule 214 |
| 2026-11-25 | [Review of rule 313: false positive on ordinary connection closes, one-shot gate blind after its first alert (TCP FIN/Maimon scan)](2026-11-25-review-rule313-fin-scan-fp/) — `mmt-rule-review` | PARTIAL | generated rule 313 (TII-SSRC-23 rule 238) |
| 2026-11-26 | [Playbook: FTP password guessing (T1110.001), headless `secrulegen` run with an Anthropic model and a cyberlab lab — input, workflow, output](2026-11-26-secrulegen-ftp-password-guessing/) — `mmt-rule-generator` via `secrulegen` | COMPLETE | 230 |
| 2026-11-25 | [Review of rule 309: false positive on apt and VPN connectivity checks adding up across servers (TII-SSRC-23 HTTP request flood)](2026-11-25-review-rule309-http-flood-fp/) — `mmt-rule-review` | PARTIAL | generated rule 309 (TII-SSRC-23 rule 234) |
| 2026-11-30 | [Engine counters & multiplicity experiment (counters ignored, N−k+1 alerts — reproducible bundle)](2026-11-30-engine-counters-multiplicity/) | COMPLETE | experiment rules 901–903 |
| 2026-11-30 | [Local model: unattended `secrulegen` run on CVE-2021-44228 with Qwen3.6-35B-A3B on vLLM (DGX Spark) — report, tool-call trace, independent replay; the rule is a rewrite of stock rule 77](2026-11-30-secrulegen-local-model-vllm/) — `mmt-rule-generator` via `secrulegen` | COMPLETE (reads as PARTIAL) | 230 (not proposed for merge) |
| 2026-12-02 | [Kitsune (NDSS 2018) benchmark: 9 captures, 3 engines + ET Open re-run, packet-level scores vs the paper's Suricata/ET baseline and Kitsune AUC](2026-12-02-kitsune/) — `mmt-rule-generator` + `snort-rule-generator` + `suricata-rule-generator` | PARTIAL | mmt 254–264, Snort/Suricata sids 1000001–1000022 |
| 2026-12-02 | [ATT&CK Enterprise PCAPNG dataset (NetworkEnterprise-US26, Muñoz-Calle et al. 2027) pilot: the 6 published pcaps, 3 engines + ET Open re-run on Snort 2 and Suricata, Table 4 detection and P-flow recall, FPR/FTTAR/GM on a CSE-CIC-IDS2018 benign subset](2026-12-02-attack-us26/) — `mmt-rule-generator` + `snort-rule-generator` + `suricata-rule-generator` | PARTIAL | mmt 265–278, Snort sids 1091001–1091053, Suricata sids 1092001–1092042 |
| 2026-12-03 | [CIC-IDS2017 Thursday benchmark vs Asad, Adhikari & Gashi (IJIS 2024): full Thursday pcap, 3 engines + ET Open (Suricata 7, Snort 3, Snort 2) and Snort 3 community re-run, flow-level sensitivity/specificity on the original and CNS2022 labels, per-attack recall](2026-12-03-cic-ids2017/) — `mmt-rule-generator` + `snort-rule-generator` + `suricata-rule-generator` | COMPLETE | mmt 285–294, Snort sids 1093001–1093043, Suricata sids 1094001–1094042 |
| 2026-12-04 | [Learn-then-detect rule patterns (#95): IP–MAC binding (ARP and frames), new peer, new port and per-host rate baseline, each learning an 8 s window then flagging deviations, tested on cyberlab baseline-then-deviation labs incl. an ARP-poisoning MitM lab, the default benign set and the engine's once-per-packet check](2026-12-04-learn-then-detect/) — `mmt-rule-generator` | PARTIAL | 295–299 (templates, not proposed for merge) |
| 2026-12-04 | [Host-tagging rule patterns (#96): an alert tags the attacker or infected host — by MAC (ARP MitM, ARP frames included) or by IP (Mirai scan) — and a rule with its own id flags the host's later packets until an expiry; MMT pairs and Suricata xbits, tested on cyberlab labs with a bystander and a quiet tail, Snort's limit documented](2026-12-04-host-tagging/) — `mmt-rule-generator` + `suricata-rule-generator` | PARTIAL | mmt 300–303, Suricata sids 1095001–1095005 (templates, not proposed for merge) |
| 2026-12-05 | [ATT&CK Enterprise PCAPNG dataset (NetworkEnterprise-US26) batch 2: 21 techniques / 41 captures (the paper's RS3 gaps plus a spread across tactics), rules written blind by the 3 generator skills on the DGX (arm64), combined load and lab cross-fire, FPR on the CSE-CIC-IDS2018 benign subset, arm64 reproduction of the pilot; dataset detection scoring waits for the 104 unpublished pcaps](2026-12-05-attack-us26-batch2/) — `mmt-rule-generator` + `snort-rule-generator` + `suricata-rule-generator` | PARTIAL | mmt 320–371, Snort sids 1091101–1091345, Suricata sids 1092101–1092390 |
| 2026-12-06 | [ATT&CK Enterprise PCAPNG dataset (NetworkEnterprise-US26) batch 3: 31 techniques (33 ids) / 35 captures (every technique one ET family misses, RS1 ○ or RS2 ○, plus the partly detected T1189 and T1566), labs built centrally from real Linux tools or source-faithful reimplementations, rules written blind by the 3 generator skills on the DGX (arm64), combined load and cross-fire over 400 lab traces, FPR on the CSE-CIC-IDS2018 benign subset; dataset detection scoring waits for the 104 unpublished pcaps](2026-12-06-attack-us26-batch3/) — `mmt-rule-generator` + `snort-rule-generator` + `suricata-rule-generator` | PARTIAL | mmt 380–441, Snort sids 1091401–1091625, Suricata sids 1092401–1092598 |
| 2026-12-06 | [ATT&CK US26 batch 3 re-run with the improved skills (#131–#135), cyberlab look-alike scenarios (cyberlab#77–#80) and MMT plugins (mmt-plugin-generator#178–#181): same 35 captures, new blind writers, comparison with batch 3; not a blind FP estimate](2026-12-06-attack-us26-batch3-rerun/) — `mmt-rule-generator` + `snort-rule-generator` + `suricata-rule-generator` | PARTIAL | mmt 600–658, Snort sids 1093401–1093625, Suricata sids 1094401–1094602 |
| 2026-12-06 | [Snort 3 and Suricata 7 engine limits seen in US26 (#134): authenticated DCE/RPC (`dce_opnum`, Suricata's dcerpc parser after NTLM), `dce_opnum` lists, URI plus response body, raw inspection after the TLS handshake, measured on the batch-3 lab traces, with the raw-header + flowbits fallbacks tested as the feasibility docs' excerpts](2026-12-06-engine-limits-us26/) — `snort-rule-generator` + `suricata-rule-generator` | PARTIAL | Snort sids 1096010–1096016, Suricata sids 1097003–1097008 (doc excerpts, not proposed for merge) |
| 2026-12-08 | [Public pcap + public Snort/Suricata rule + publication for 20 popular attacks (15 meet all three), with a Suricata 7 + ET Open and Snort 3 + community replay of the near misses: Zerologon, Heartbleed, Spring4Shell, Cobalt Strike and AsyncRAT fire, Mirai and BlueKeep do not](2026-12-08-public-pcap-rule-evidence/) — research + replay, no rules generated | COMPLETE | none (ET Open and Snort 3 community SIDs) |
