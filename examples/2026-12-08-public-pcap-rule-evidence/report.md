# Public pcap + public Snort/Suricata rule + publication: 20 popular attacks, with a replay of the gaps

## 1. Question and result

We looked for well-known attacks where three public things exist:
- a pcap of the attack;
- Snort or Suricata rules that detect it;
- a publication showing those rules firing on that attack.

We checked over 30 candidates and kept the 20 with the best evidence.

**Result: 15 of the 20 meet all three criteria.** In section 2, the "fired" column names the rule or ruleset the publication itself ran.

The other 5 are near misses (section 3). For four of them, Zerologon, Heartbleed, Spring4Shell and Cobalt Strike, our own replay (section 4) shows a public ET Open rule firing on the public pcap, but no publication shows it. For Mirai, no Mirai rule fired on IoT-23 traffic.

The replay also gave readable SIDs for EternalBlue and Emotet, whose publications show the alerts only in screenshots. For BlueKeep, no BlueKeep rule fired on the public ISC captures, so that row rests only on Talos's test on its own traffic.

Method:
- Candidates came from widely exploited CVEs and the classic attack classes of public IDS datasets.
- Every SID was checked against the ET Open (Suricata 7) and Snort 3 community rule files downloaded 2026-12-07.
- Every pcap URL returned HTTP 200, or was downloaded and checked against its sha256 in evidence/pcaps.tsv.
- Publications were read, and the line that ties the rule to the traffic was quoted where one exists.

Rows are ordered by strength of evidence, not by popularity.


15 of these 20 meet all three criteria (AsyncRAT was added after the 2026-12-08 replay). The other 5 are near misses. Rows are ordered by strength of evidence, not by how popular the attack is.

"Fired" means the rule or ruleset the publication actually ran and reported. "Related" lists SIDs that exist but that no source showed firing on that traffic. All SIDs were checked against ET Open (Suricata 7.0.3 tarball) and the Snort 3 community ruleset, both downloaded 2026-12-07. The ISC, itsreallynick and Korving-F pcap URLs returned HTTP 200.

## 2. Attacks that meet the criteria

| # | Attack | Public pcap | Fired (public ruleset) | Publication | Related SIDs |
|---|---|---|---|---|---|
| 1 | SSH brute force | CSE-CIC-IDS2018 | ET Open: "ET SCAN Potential SSH Scan" (2001219); "ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack" (2006546) | Mézešová, Sokol, Bajtoš, "Evaluation of Attackers' Skill Levels in Multi-Stage Attacks", *Information* 11(11):537, 2020, §4.2 | — |
| 2 | Web XSS | CSE-CIC-IDS2018 | ET Open 2009714 "Script tag in URI Possible Cross Site Scripting Attempt" (3724 alerts) | Mézešová 2020 §4.2 | — |
| 3 | SQL injection (sqlmap-style) | CSE-CIC-IDS2018 | ET Open WEB_SERVER: UNION SELECT (2006446 family), "SQL Errors in HTTP 200 Response (error in your SQL syntax)" (2016672), Information Schema Access, SELECT VERSION | Mézešová 2020 §4.3 | — |
| 4 | HTTP DoS (GoldenEye) | CSE-CIC-IDS2018 | ET Open 2018208 "ET DOS Inbound GoldenEye DoS attack" (5 alerts; disabled by default) | Mézešová 2020 §4.1 | — |
| 5 | Log4Shell CVE-2021-44228 | github.com/fox-it/log4shell-pcaps (LDAP/RMI/LDAPS, 8 evasions) | Fox-IT Suricata rules 21003733–21003751 (in the repo) | Fox-IT/NCC RIFT, "Log4Shell: Reconnaissance and post exploitation network detection" (Dec 2021) + repo pcap→SID table | ET 2034647+; Snort 58722–58724 |
| 6 | EternalBlue MS17-010 / WannaCry | isc.sans.edu/diaryimages/eternalblue.pcap; malware-traffic-analysis.net 2017-05-18 | ET Open on Security Onion (MTA guest post, screenshot) | SANS ISC diary 22304 (pcap + Snort 41978); MTA 2017-05-18 | Snort 41978; ET 2024218/2024220 |
| 7 | Citrix ADC CVE-2019-19781 | github.com/itsreallynick/pcap | Mandiant Snort rule sid 201919781, written against these pcaps | Mandiant, "Rough Patch: I Promise It'll Be 200 OK" (2020) | Snort 52620; ET 2029206 |
| 8 | BlueKeep CVE-2019-0708 | isc.sans.edu/diaryimages/BlueKeepPCAPs.tgz (ISC diary 24960) | Snort 50137 (community) alerting on exploit traffic | Talos, "Using Firepower to defend against encrypted RDP attacks like BlueKeep" (2019); Talos's own traffic | ET 2027369 (NCC Group) |
| 9 | DNS tunneling (iodine, dnscat2) | github.com/Korving-F/dns-tunnel-dataset | Suricata and Snort tunnel rules (100% / 85.7% / 66.7% recall) | Qutqut, "A Comparative Evaluation of Snort and Suricata for Detecting Data Exfiltration Tunnels in Cloud Environments", *J. Cybersecur. Priv.* 6(1):17, 2026; the paper used its own traffic | — |
| 10 | TrickBot | MTA 2018-02-01 | ET Open "ABUSE.CH SSL Blacklist Malicious SSL certificates detected" (generic) | MTA post 2018-02-01 | ET 2031241 |
| 11 | Qakbot | MTA 2023-02-27 | "ET MALWARE Observed Qbot Style SSL Certificate" (2035530, in ET Open) | Stamus Networks, "Malware PCAP Analysis Made Easy" Part 3 (ran ET Pro) | ET 2044920 |
| 12 | Emotet (+ Cobalt Strike) | MTA 2022-03-29 | Suricata alerts (Security Onion; SIDs only in screenshots) | Security Onion blog, "Quick Malware Analysis: Emotet and Cobalt Strike pcap from 2022-03-29" | ET 2035053 + Emotet family |
| 13 | FTP brute force | CIC-IDS2017 Tuesday (FTP-Patator) | Snort community (classtypes only, ~21.7k of 121k packets) | Lindstedt, Uppsala MSc thesis 2022 | ET 2010642, 2002383 |
| 14 | Port scan | CIC-IDS2017 Friday (PortScan) | Snort community (classtypes only, ~1.3k of 324k packets) | Lindstedt 2022 | ET SCAN family |
| 15 | AsyncRAT | malware-traffic-analysis.net 2024-01-09 | ET Open 2054659 "ET MALWARE ASYNC RAT Payload Inbound" (our replay confirms this SID; section 4) | daniyyell.com, "Analyzing AsyncRAT Infection Traffic with SELKS" (SELKS ships ET Open) | ET 2030673 (AsyncRAT server SSL cert) |

## 3. Near misses

| Attack | What exists | What's missing |
|---|---|---|
| Cobalt Strike | MTA 2019-07-03 and 2021-02-12 pcaps; ET 2071990; Snort 56592–56609 | Only ET **Pro** was shown firing |
| Zerologon CVE-2020-1472 | corelight/zerologon traces and sbousseaden/PCAP-ATTACK pcaps; ET 2030871, 2035262 | No publication shows them firing; a tool doc reports the ET exploit rule no longer fires on the PCAP-ATTACK capture |
| Heartbleed CVE-2014-0160 | CIC-IDS2017 Wednesday; blacktop/docker-zeek heartbleed.pcap; Snort 30510–30517 | Only a "rules released" statement |
| Spring4Shell CVE-2022-22965 | DidierStevens/FalsePositives capture-spring4shell.pcap; ET 2035674–2035676; Snort 59388, 59416 | Only a "can detect" statement |
| Mirai | IoT-23; ET 2028989 + Mirai family | The paper (Amrita ACT 2024) used its own traffic and named no rules |

Dropped (no public pcap or no public rule): Shellshock, Struts2 CVE-2017-5638, ProxyShell, Confluence CVE-2022-26134, Botnet Ares, ICMP tunneling, Modbus.


## 4. Our replay (2026-12-08): own evidence, not a publication

Setup:
- Engines: Suricata 7.0.17 (jasonish/suricata, pinned digest) with ET Open as shipped (disabled rules left off), and Snort 3.7.3.0 with the Snort 3 community rules.
- Both ran through the repo's skills/*-rule-generator/scripts wrappers.
- HOME_NET=RFC 1918, EXTERNAL_NET=any.
- Every replay exited 0 with packets read.
- Per-run alert logs are in evidence/runs/<id>/, and per-pcap counts are in evidence/alerts-summary.json.

| Pcap | Suricata + ET Open (attack-specific alerts) | Snort 3 + community | Verdict |
|---|---|---|---|
| AsyncRAT (MTA 2024-01-09) | 2054659 "ET MALWARE ASYNC RAT Payload Inbound"; 2030673 AsyncRAT Server SSL cert | none | **Confirmed.** This is the rule the SELKS blog showed, so AsyncRAT meets the criteria. My earlier "not in ET Open" note was wrong. |
| Cobalt Strike (MTA 2019-07-03, Hancitor + CS) | 2033713 "Cobalt Strike Beacon Observed" ×118; 2037020 "Suspected Cobalt Strike Beacon User-Agent String" ×124; 2034127 Hancitor Checkin ×40 | 1:27919 (Zeus-style POST; generic) | Confirmed by our replay; the publication still used ET Pro |
| Zerologon (corelight/zerologon trace) | 2030870 Phase 1/3, 2035260 Phase 2/3, 2030871 ×5, 2035262 Phase 3/3 (full chain) | none | Confirmed by our replay |
| Zerologon (sbousseaden/PCAP-ATTACK) | no alerts at all | none | Miss, matching the tool documentation's report |
| Heartbleed (blacktop/docker-zeek) | 2018377, 2018382 (Large HeartBeat Response) | 1:30786 ×2 | Confirmed by our replay (both engines) |
| Spring4Shell (DidierStevens) | 2035678 "Possible SpringCore RCE/Spring4Shell Inbound" | none | Confirmed by our replay |
| Mirai (IoT-23 34-1; 35-1 telnet/port-80 slices) | only generic IRC and ELF-download alerts; no Mirai rule | IRC policy; 1:32009 Linux.Backdoor.Flooder (35-1) | **Not confirmed.** Still a near miss. |
| EternalBlue (ISC eternalblue.pcap) | 2024297 ×3, 2024218 ×3, 2024217, 2024216 DOUBLEPULSAR | 1:41978 ×45, 1:42944, 1:42331 Doublepulsar | Row 6 now has readable SIDs |
| Emotet (MTA 2022-03-29) | 2034882 "Win32/Emotet HTML Template Response"; Threatview Cobalt Strike C2 IP list | none | Row 12 now has a readable SID |
| BlueKeep (ISC BlueKeepPCAPs: rdp, rdpmac, rdpmacclear, rdpvulnpoc30) | only RDP info rules (2001330, 2027412); 2027369 did not fire | 1:1448 / 1:2418 policy; 50137 did not fire | Row 8 rests only on Talos's own traffic. The ISC captures are mostly TLS-encrypted RDP. |


## 5. Limits

- **Today's rules, not contemporaneous ones.** The replay uses ET Open and Snort 3 community as downloaded on 2026-12-07. Several rules were written after the captures were published, possibly from these very captures. A hit shows that today's ruleset catches the attack, not that it caught it at the time.
- **ET Open as shipped.** Rules that are disabled upstream stay disabled. For example, the GoldenEye rule 2018208 that Mézešová et al. saw fire is off by default.
- **No pcaps in the repo.** Several captures carry live malware (the malware-traffic-analysis.net and IoT-23 ones), and bundle policy keeps third-party dataset pcaps out. evidence/pcaps.tsv lists each source page, download URL, archive password scheme, sha256 and packet count, and evidence/scripts/fetch-pcaps.sh re-downloads and checks them.
- **Run-to-run variation.** A second full run of evidence/scripts/replay.sh, on freshly downloaded pcaps (all sha256 matched), fired the same attack-specific SIDs with the same counts. Only generic alert counts moved by one: the three ET INFO NTLM rules went from 1 to 2 on zerologon-corelight, and four ET CHAT IRC rules each rose by 1 on mirai-iot23-34-1. Snort's counts did not change.
- **HOME_NET.** It is RFC 1918 and EXTERNAL_NET is any. The wrappers' default HOME_NET=any makes some ET rules fail to load. A victim with a public address (some IoT-23 flows) only matches rules that point to EXTERNAL_NET or any.
- **Only the near misses and three weak rows were replayed.** The CIC-IDS2017/2018 rows rest on the cited publications. The 2026-12-03-cic-ids2017 bundle has our own ET Open replay of the CIC-IDS2017 Thursday capture.
- **Publication tiers.** Rows 1–4 are peer-reviewed. The DNS-tunnel paper used its own traffic. Rows 13–14 are a master's thesis that reports alert categories only. The rest are vendor or researcher reports.

## 6. Reproduce

```bash
# downloads ~140 MB of untrusted captures; use a new empty dir outside the repo
examples/2026-12-08-public-pcap-rule-evidence/evidence/scripts/fetch-pcaps.sh /tmp/pcap-evidence
# rulesets: see evidence/versions.md for the URLs and the sha256 of the copies used here
examples/2026-12-08-public-pcap-rule-evidence/evidence/scripts/replay.sh \
  /tmp/pcap-evidence <et-open>/rules <snort3-community-rules>/snort3-community.rules /tmp/pcap-evidence-out
```

Engines run in Docker through the skills' wrappers: `skills/suricata-rule-generator/scripts/suricata.sh` and `skills/snort-rule-generator/scripts/snort.sh`.

## 7. Files

| Path | Contents |
|---|---|
| `report.md` | This report |
| `evidence/pcaps.tsv` | Source page, download URL, archive password scheme, file, sha256 and packet count of each replayed pcap |
| `evidence/alerts-summary.json` | Per pcap: packets, then alert counts by SID for Suricata + ET Open and for Snort 3 + community |
| `evidence/runs/<id>/suricata/fast.log` | Suricata alerts, one line per alert |
| `evidence/runs/<id>/snort/alert_json.txt` | Snort 3 alerts (JSON lines) |
| `evidence/scripts/fetch-pcaps.sh` | Download, unpack and hash-check the pcaps |
| `evidence/scripts/replay.sh` | Replay them through both engines |
| `evidence/versions.md` | Engine images and ruleset hashes |
