# Versions and checksums (CIC-IDS2017 Thursday, issue #90)

Generated 2026-12-03T21:52:39Z on the replay host by evidence/scripts/versions.sh.

## Harness host

- lg-montimage, Linux 6.8.0-149-generic x86_64, 16 cores, 31 GB RAM
- Docker version 29.9.3, build 5457199, Python 3.12.3, tcpdump version 4.99.4, Capinfos (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).
- Nothing ran on macOS: the Mac only edited files and ran ssh/rsync.

## Engines

| Engine | Version | How it was run |
|---|---|---|
| Snort 3 | `INFO image snort-rule-generator/snort:3.7.3.0 d3fd490660a5 3.7.3.0` | skills/snort-rule-generator/scripts/snort.sh replay, via the copy .snort-cic.sh that adds `-y -U` (UTC timestamps with the year) and the HOME_NET/EXTERNAL_NET override (snort3_vars.sh) |
| Suricata 7 | `INFO image jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51 6f915ca62512 7.0.17` | skills/suricata-rule-generator/scripts/suricata.sh replay --var HOME_NET=[192.168.10.0/24] --var EXTERNAL_NET=!$HOME_NET |
| Snort 2 (supplementary) | Version 2.9.20 GRE (Build 82), image attack-us26/snort2:2.9 (13c7f0d09ee7) | stock Debian snort.conf adapted by et_prep.sh, `-k none -y -U` |
| MMT-Security | `MMT-Security version 1.2.20 (a78a4fd - Nov 19 2026 22:48:40) using DPI version 1.10.3 (fdaaed7b)`; git a78a4fd GitHub Action script uses a given MMT-DPI version, tag v1.2.20 | `mmt_sec_standalone -t <pcap> -f <outdir>/` with LD_LIBRARY_PATH=~/mmt-latest/dpi/lib |
| MMT-DPI | libmmt_core.so.1.10.3 (from ~/mmt-latest/dpi/lib) | the task note said `mmt_sec_standalone -h` prints DPI 1.10.1; on this host it prints the version above, and the libraries are libmmt_core.so.1.10.3 |

## Dataset checksums

| File | md5 | sha256 | Reference |
|---|---|---|---|
| pcap/Thursday-WorkingHours.pcap (8302500180 bytes) | 043d37cd08de4e165a5498d0d6564a65 | 38f8b1bb276849bf1721f7c4de22bebfa7f59a74e52286d4c0a37edbb118fe01 | CIC .md5: 043d37cd08de4e165a5498d0d6564a65 (match); sha256 agreed by four public mirrors: 38f8b1bb276849bf1721f7c4de22bebfa7f59a74e52286d4c0a37edbb118fe01 (match) |
| GeneratedLabelledFlows.zip | 5ca3f8f69e3514950681615824149973 | 7bdbef286f8893f31c6db12105fa097fa5c2dcc6733179037a08129d150ea27a | CIC .md5: 5ca3f8f69e3514950681615824149973 (match) |
| CICIDS2017_improved.zip (CNS2022) | 2934bd5cdf0f8882ce82f83da0a12c79 | 97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883 | no published checksum; thursday.csv inside: 78a4d11eaf473d099e30e71ddb01e0f38218e844c0a9cdd36602145d674af482 |

Both CIC files were downloaded through the official CIC form (cicresearch.ca download.php), not from mirrors.
pcap: 9,322 k;2017-07-06 11:58:58.492265;2017-07-06 20:04:44.364012; (UTC). Every replay must report 9,322,025 packets (score.py packets_ok).

## Rulesets (baselines)

~~~
Baseline rulesets for the CIC-IDS2017 Thursday re-run (issue #90). Replay host: lg-montimage, Linux x86_64
Vars (all baselines): HOME_NET=[192.168.10.0/24] EXTERNAL_NET=!$HOME_NET, every *_SERVERS = HOME_NET.
  172.16.0.1 (firewall inside address; NATed attacker traffic to 192.168.10.50) is therefore EXTERNAL.

et-suricata: ET Open for Suricata 7.0.17 (Suricata 7.0.17, jasonish/suricata pinned digest)
  URL https://rules.emergingthreats.net/open/suricata-7.0.17/emerging.rules.tar.gz
  downloaded 2026-12-03T09:16:03Z   sha256 d48bc8367258ec04fc807de13751b5ed64cdadc4529b7250d40f8586de04e48e
  version.txt 11347   Last-Modified Wed, 02 Dec 2026 22:02:15 GMT
  enabled rules: 53125   load: 53125 rules successfully loaded, 0 rules failed

et-snort3: ET Open for Snort 2.9.0, enabled rules, converted with snort2lua (Snort 3.7.3.0 image)
  URL https://rules.emergingthreats.net/open/snort-2.9.0/emerging.rules.tar.gz
  downloaded 2026-12-03T09:16:04Z   sha256 dcbc490ba1772eb09e67bf05a389e9fa8d72aec79c451b6b8b50eec797081806
  version.txt 11347   Last-Modified Wed, 02 Dec 2026 22:02:07 GMT
  enabled 2.9 rules: 53005   after snort2lua and the Snort 3 load test: 52959 loaded (2 disabled by the load test, et-snort3.disabled.tsv)
  snort2lua output: ERROR: 39 errors occurred while converting ERROR: see /w/snort2lua.err for details 
  thresholds: snort2lua moved 2858 "threshold:" options into 2858 event_filter entries; run_one.sh loads them (filters.lua)

community-snort3: Snort 3 community ruleset (Snort 3.7.3.0)
  URL https://www.snort.org/downloads/community/snort3-community-rules.tar.gz
  downloaded 2026-12-03T09:16:05Z   sha256 1f5f29b0292454bcbf320e81b840f0723b70c03be4e1ae4c1e1dbf3c17772034
  rule lines in file: 4041   enabled as shipped and loaded: 4041   disabled by load test: 0

et-snort2 (supplementary): the same ET Open 2.9.0 enabled rules on Snort 2.9.20 (attack-us26/snort2:2.9), stock Debian snort.conf
  (stream5 max_tcp 1048576, frag3, http_inspect, ...; checksum_mode none; no SO rules), -k none -y -U
  loaded rules: 53005   disabled as unloadable: 0
~~~

snort2lua conversion (et-snort3): 53005 enabled ET 2.9 rules in; snort2lua converted 52961 and commented out 44 it could not convert; the Snort 3 load test rejected 2 more; 52959 loaded.

## Replays

| Ruleset | rc | packets | seconds | vars | started (UTC) | rule files (sha256 in runs/<rs>/rules.sha256) |
|---|---|---|---|---|---|---|
| community-snort3 | 0 | 9322025 | 258 | HOME_NET=192.168.10.0/24,EXTERNAL_NET=!HOME_NET (default) | 2026-12-03T09:18:18Z | 2 |
| et-snort2 | 0 | 9322025 | 545 | HOME_NET=192.168.10.0/24,EXTERNAL_NET=!HOME_NET (default) | 2026-12-03T09:18:18Z | 3 |
| et-snort3-nofilters | 0 | 9322025 | 688 | HOME_NET=192.168.10.0/24,EXTERNAL_NET=!HOME_NET (default) | 2026-12-03T09:18:18Z | 2 |
| et-snort3 | 0 | 9322025 | 589 | HOME_NET=192.168.10.0/24,EXTERNAL_NET=!HOME_NET | 2026-12-03T09:48:41Z | 2 |
| et-suricata-extany | 0 | 9322025 | 41 | HOME_NET=192.168.10.0/24,EXTERNAL_NET=any | 2026-12-03T09:29:41Z | 1 |
| et-suricata | 0 | 9322025 | 66 | HOME_NET=192.168.10.0/24,EXTERNAL_NET=!HOME_NET (default) | 2026-12-03T09:18:18Z | 2 |
| mmt | 0 | 9322025 | 22 | HOME_NET=192.168.10.0/24,EXTERNAL_NET=!HOME_NET | 2026-12-03T21:52:01Z | 10 |
| snort-lab | 0 | 9322025 | 72 | lab(any,any) | 2026-12-03T11:15:21Z | 18 |
| snort | 0 | 9322025 | 73 | HOME_NET=192.168.10.0/24,EXTERNAL_NET=!HOME_NET | 2026-12-03T11:15:21Z | 18 |
| suricata-lab | 0 | 9322025 | 19 | lab(any,any) | 2026-12-03T11:15:21Z | 13 |
| suricata | 0 | 9322025 | 19 | HOME_NET=192.168.10.0/24,EXTERNAL_NET=!HOME_NET | 2026-12-03T11:15:21Z | 13 |
