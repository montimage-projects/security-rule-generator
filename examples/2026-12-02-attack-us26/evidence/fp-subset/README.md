# CSE-CIC-IDS2018 benign subset for FPR and FTTAR (issue #91)

The paper (Muñoz-Calle et al., *Computers & Security* 172, 2027, 105189) measures
false positives by replaying the benign ("clean") flows of CSE-CIC-IDS2018:
78,694,206 flows over 10 days. Every alert there counts as a false positive. FPR
is per flow and FTTAR = FP / TP. The full set is 452.8 GiB of pcap, so this
bundle uses a documented subset. **FPR and FTTAR measured on it are subset
figures. Only the full 10-day set is directly comparable with the paper's Table 5.**

## What was selected

| | |
|---|---|
| Day | Wednesday 14-02-2018 |
| Source object | `s3://cse-cic-ids2018/Original Network Traffic and Log data/Wednesday-14-02-2018/pcap.zip` (39,913,353,098 B, ETag `"845cbc33e555f5906ea5c9bc520113ab-2380"`, Last-Modified 2018-10-11 12:22:03 GMT) |
| Members | Every per-host capture `pcap/cap{DESKTOP,EC2AMAZ,PC1,WIN}*-172.31.64.N` and `-172.31.65.N`: 204 hosts (38 DESKTOP-AN3U28N, 75 EC2AMAZ-O4EL3NG, 36 PC1, 55 WIN-J6GMIG1DQE5) |
| Selection regex | `^pcap/cap(DESKTOP\|EC2AMAZ\|PC1\|WIN)[^/]*-172\.31\.6[45]\.[0-9]+$` |
| Excluded | Every `UCAP*` (server-room) member, including `UCAP172.31.69.25`, the victim of that day's attacks. Also all hosts in 172.31.66–69.x, to stay within the disk budget. |
| Size | 20,992,148,613 B as archived (19.6 GiB), 20,992,237,407 B after repair (see below); classic pcap (libpcap), not pcapng |
| Packets | 40,637,634 total; 39,757,992 of them TCP/UDP/ICMP/ICMPv6 |
| Time span | 1518611289.38 to 1518648833.95 epoch, i.e. 2018-02-14 12:28 to 22:53 UTC (08:28 to 18:53 local, UTC−4), about 10.4 h |
| Location on lg-remote | `~/datasets/cic-ids2018-benign/wed-14-02/pcap/*.pcap` (not committed) |

Integrity manifests are in this directory: `SHA256SUMS.archive` lists the members
as they come out of the zip. Each one is checked against the zip's CRC32 and size
during the download. `SHA256SUMS.repaired` lists the files as the IDS replay
should use them. CSE-CIC-IDS2018's licence allows redistribution, so these hash
lists can be committed. The pcaps themselves are kept out of git anyway (about
21 GB).

## Why this subset is benign

1. **The day's attacks are narrow and target one server.** In the UNB attack
   table (Table 2 on the dataset page), the only attacks on 14-02 are:
   FTP-BruteForce from 172.31.70.4 (public 18.221.219.4) to 172.31.69.25
   (public 18.217.21.148), 10:32–12:09; and SSH-Bruteforce from 172.31.70.6
   (public 13.58.98.64) to the same server, 14:01–15:31. The department hosts
   are neither attacker nor victim. The other days were rejected for this reason:
   on the botnet day (02-03) ten internal 172.31.69.x hosts are bot victims, and
   on the infiltration days (28-02, 01-03) internal hosts are compromised and
   scan the network; the DoS/DDoS days have flood side effects; and Tuesday
   20-02 (DDoS LOIC) is a 41 GB RAR that can't be range-read and may be where the
   pilot's LOIC-based T1498.001 pcaps came from.
2. **Per-host captures.** The archive holds one capture per host. A department
   host's pcap only contains that host's own traffic, so it cannot contain the
   brute-force packets aimed at 172.31.69.25.
3. **Checked, not assumed.** `prepare_fp.sh verify` runs
   `tshark -Y 'ip.addr==<each attacker/victim IP>'` over all 204 files. Result:
   **0 packets** to or from 172.31.70.4, 18.221.219.4, 172.31.70.6, 13.58.98.64,
   172.31.69.25 or 18.217.21.148.
4. **The day's labels agree.** The day's CICFlowMeter CSV
   (`Processed Traffic Data for ML Algorithms/Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv`,
   sha256 `acff8bc61376ee031d80878ee6099e0b1a87a1bd711d8068298421418c9f8147`)
   has 667,626 Benign, 193,360 FTP-BruteForce and 187,589 SSH-Bruteforce rows.
   Every non-benign row is on TCP/21 at 10–12 h or TCP/22 (30 rows on 21) at
   14–15 h, which matches the attack table. No other attack label appears that day.

Even so, "benign" means "not part of the labelled attack". Real background traffic
can trigger signatures (scanners on the Internet, P2P, odd TLS). The paper counts
these as false positives too, so the subset stays as captured.

## Benign flow count (FPR denominator)

The CICFlowMeter CSV **cannot** be the denominator:

- this day's CSV has no IP columns (only `Dst Port, Protocol, Timestamp, …,
  Label`), so its rows cannot be restricted to the selected hosts;
- it has exactly 1,048,576 lines (1,048,575 data rows + header): it was cut at
  the spreadsheet row limit, so it is not a full-day count either. The day's 10
  CSVs add up to far less than 78.7 M, so the paper's figure was not taken from
  them. The paper computed its own flows from the pcaps.

So flows are counted from the subset's packets (`prepare_fp.sh flows`). tshark
writes `proto|src|dst|sport|dport<TAB>time` for every TCP/UDP/ICMP(v6) packet. For
ICMP the ports are replaced by the ICMP type and identifier, the key the NetworkEnterprise-US26
flow CSVs use. The records of all 204 files are merged and sorted,
and keys are counted. If two captured hosts talked to each other, the shared
packets would give the same key at almost the same time and be counted once.
In fact **no key appears in more than one file** (checked per file with
`sort -u`, then merged): the 204 captures do not overlap, so each pcap can be
replayed on its own without double-counting alerts.

| Flow definition | Flows |
|---|---:|
| **Unidirectional 5-tuple, no time split (headline)** | **4,259,831** |
| Unidirectional, split on idle gap > 120 s | 4,675,807 |
| Unidirectional, split on idle gap > 600 s | 4,622,617 |
| Bidirectional (direction-normalised) 5-tuple, no time split | 2,230,228 |
| Bidirectional, split on idle gap > 120 s | 2,455,521 |
| Bidirectional, split on idle gap > 600 s | 2,420,473 |

Distinct unidirectional keys by protocol: TCP 2,559,598, UDP 1,693,774, ICMP 6,254,
ICMPv6 204, GRE 1 (total 4,259,831).

**Headline denominator: 4,259,831 unidirectional 5-tuple flows.** The
paper's own dataset defines flows as unidirectional, keyed on
(IP_Src, IP_Dst, Src_Port, Dst_Port, IP_Protocol), with ICMP keyed on type and id.
It does not say how it split the 78.7 M CIC-IDS2018 benign flows in time, so the
idle-split rows above give the range: +8.5 % at 600 s, +9.8 % at 120 s. A
bidirectional count, closer to CICFlowMeter, halves the denominator and doubles
the FPR. Report it next to the headline if the scoring uses bidirectional
attribution. Sanity check: 204 of the day's ~440 captures (43 % of the day's
uncompressed bytes) give 4.26 M flows. That extrapolates to ~9–10 M per day,
the same order as 78.7 M over 10 days.

To compute FPR later:

- Replay each of the 204 pcaps on its own (don't merge them).
- Each alert marks exactly one unidirectional key: the alerting packet's
  (proto, src, dst, sport, dport), or (1, src, dst, type, id) for ICMP. FP flows =
  the number of distinct keys in the union over all 204 replays. FPR = FP flows /
  4,259,831.
- If the scoring uses bidirectional attribution instead (key normalised by
  direction), use the bidirectional denominator 2,230,228. Don't mix the two.
- FTTAR = FP / TP. **It is not comparable with the paper as measured here.** FP
  grows with benign volume, and this subset holds 1/18.5 of the paper's benign
  flows (78,694,206 / 4,259,831), while TP comes from 6 pilot pcaps, not 110. To
  put it on the paper's scale, extrapolate FP to FPR × 78,694,206 and state that
  the TP side covers only 6 techniques.

## Problem found: corrupt captures in the archive (repaired)

28 of the 38 `capDESKTOP-AN3U28N-*` files have broken pcap record headers
inside the archive (the zip CRC matches, so the damage is in the published data, not
the download). For example, Wireshark reads 112,600 packets of
`…172.31.64.111` and then stops on a "1,866,473,388-byte packet". pcapfix 1.1.7
(Ubuntu 24.04 package) resyncs them: 689 packet headers corrected across 28 files
(`pcapfix-summary.txt`), with all packets kept (e.g. 219,837 packets instead of
112,600 for .64.111). pcapfix reports the pattern as "ascii-mode FTP transfer"
damage and warns that payload bytes may still be altered. The repaired files
replace the originals in `pcap/`. Their hashes are in `SHA256SUMS.repaired`.
**Any IDS decoder alert on these 28 files (bad length, truncated header) should
be checked against this before it is counted as a rule false positive.** The other
176 files parse cleanly ("looks proper").

## Reproduce

On a Linux host with python3, tshark/capinfos, docker and ~25 GB free (no AWS
credentials needed; the bucket is public):

```bash
# layout and sizes (aws CLI in docker, unsigned)
docker run --rm amazon/aws-cli s3 ls --no-sign-request --recursive \
  --summarize --human-readable s3://cse-cic-ids2018/

# list the members of the day's zip without downloading it
python3 zipget.py --list Wednesday-14-02-2018

# download (HTTP range requests, ~21 GB, a few minutes), repair, verify, count
ROOT=~/datasets/cic-ids2018-benign bash prepare_fp.sh all
# or step by step: download | repair | verify | flows
# (re-runs are safe: verified members are skipped, and download accepts a
#  file's archive hash or its repaired hash)
```

- `zipget.py` reads the zip's central directory over HTTP Range, then fetches
  each selected member with one ranged GET of its compressed bytes, inflates it,
  checks CRC32 and size, and writes `<member>.pcap`. No zip fragments are kept.
- `prepare_fp.sh` holds the selection regex and the attacker/victim IPs, and
  runs pcapfix in an `ubuntu:24.04` container. Packet tables go to
  `wed-14-02/work/` (2.6 GB, gzip, local only).
- `flowcount.py` counts keys and idle-split flows over the sorted packet stream.

Disk on lg-remote after preparation: 21 GB under `~/datasets/cic-ids2018-benign`
(pcaps 20 GB, packet tables 2.6 GB, the day's CSV 342 MB).

## Licence and citation

CSE-CIC-IDS2018 is not under the NetworkEnterprise-US26 CC BY-NC-ND licence.
Its terms (UNB CIC page, section 5): "You may redistribute, republish, and mirror
the CSE-CIC-IDS2018 dataset in any form. However, any use or redistribution of
the data must include a citation to the CSE-CIC-IDS2018 dataset and a link to
[the AWS registry page](https://registry.opendata.aws/cse-cic-ids2018)." This
bundle still commits no pcaps or packet/flow tables: only scripts, hash
manifests and aggregate counts.

- Iman Sharafaldin, Arash Habibi Lashkari, Ali A. Ghorbani, "Toward Generating a
  New Intrusion Detection Dataset and Intrusion Traffic Characterization",
  4th International Conference on Information Systems Security and Privacy
  (ICISSP), Portugal, January 2018.
- A Realistic Cyber Defense Dataset (CSE-CIC-IDS2018) was accessed on 2026-12-02
  from https://registry.opendata.aws/cse-cic-ids2018.
- Dataset page: https://www.unb.ca/cic/datasets/ids-2018.html

## Caveats

- One day out of ten, and 204 of ~440 hosts (department subnets 172.31.64/65
  only; no server-room hosts). Server-side traffic (the web/FTP/SSH servers
  that the rules target most) is under-represented, so FPR here is probably a
  lower bound for server-facing rules.
- The packet-derived flow count is not CICFlowMeter's flow definition. The
  paper's own definition for the 78.7 M figure isn't given beyond "flows", so
  the headline follows the dataset's unidirectional 5-tuple keying, and the
  other rows in the table give the range.
- 28 repaired DESKTOP captures (see above).
- A single GRE packet and a few tunnelled packets are keyed on their outer
  header. ICMP errors that quote a TCP/UDP header are keyed on proto 1 with the
  quoted ports. Their effect on the counts is negligible.
- The repair step was smoke-tested on one corrupt and one clean member: pcapfix
  output is deterministic and matches `SHA256SUMS.repaired`.
