# Research and evidence sources

Read this in Step 2. It lists where to get attack facts and where to get **evidence traffic** (a pcap that contains the attack). Every indicator written into `research.md` cites one of these sources by URL or file path.

## Attack facts

| Input | First call | Then read |
|---|---|---|
| CVE id | `scripts/fetch_intel.py CVE-YYYY-NNNN` (cve.org API, falls back to NVD) | the advisory and one PoC from the printed "likely PoC" references; vendor patch diff when the payload shape is unclear |
| ATT&CK technique `T1234[.001]` | `scripts/fetch_intel.py T1234` | the technique's Procedure Examples and Detection section; the network data components |
| CAPEC id | `scripts/fetch_intel.py CAPEC-123` | the "Execution Flow" section |
| Plain text | no script | the protocol RFC/spec section the attack abuses; a public write-up naming the tool used |

**ATT&CK and CVE ids, for every input.** Whatever the input, find the attack's MITRE ATT&CK technique and CVE ids and record them under `## References` in `research.md`, each with the page that confirms it, or `none found — searched: <where>` (`references/attack-signal.md` → *Finding the references*). An id input or a fetched advisory often names them; for a plain-text input, look the behaviour up on attack.mitre.org and the vulnerability on cve.org or NVD, and confirm a candidate with `scripts/fetch_intel.py <id>`. Never an id from memory.

**CAPEC ids, optional.** `scripts/fetch_intel.py <T-id> --capec` lists the CAPEC attack patterns mapped to a technique, and `scripts/fetch_intel.py <CVE-id> --capec` those linked to the CVE's CWE ids. Each is a candidate: keep it under `## References` only when its page (`scripts/fetch_intel.py CAPEC-<n>`) describes this attack, else record `CAPEC: none found — searched: <where>`. CAPEC covers floods and scans poorly, so `none found` is common; the lookup never blocks the run.

Extract **network-observable indicators** only: protocol and port, message type, field values or ranges, payload substrings, ordering of messages, counts and time windows, direction (client → server). Host-only indicators (process names, registry keys, file hashes on disk) cannot be detected by mmt-security — list them under "not detectable on the wire".

Use `curl -sL <url>` to read pages. When the network is unavailable, say so in `research.md`, continue from the user's description, and mark the affected indicators `unverified`.

## Existing rules

Search before designing: `references/existing-work.md` part 1 says where, how to record matches, and what counts as covering the same attack. Step 6 searches again once the rule exists.

## Evidence traffic — search every source

Search sources 1 and 2 in full and record **every** pcap that holds the attack, not only the first. Record its URL or path and its SHA-256 (`sha256sum`) in `research.md` under `## External traces`. These external traces are tested alongside the generated ones (source 3); they replace a generated trace only when cyberlab is unavailable or BLOCKED.

1. **This repo**: `ls check/pcap test/pcap` and `grep -ril <keyword> rules/*.xml`. An existing rule's comment often names its pcap source.
2. **Purpose-built public pcaps**:
   - Wireshark SampleCaptures — https://wiki.wireshark.org/SampleCaptures
   - NETRESEC list of public pcap repositories — https://www.netresec.com/?page=PcapFiles
   - Malware-Traffic-Analysis.net — https://www.malware-traffic-analysis.net (zip password `infected`; pcaps only, never extract or run binaries)
   - `github.com/search?q=<CVE-id>+pcap&type=code` and repositories such as `nhnghia/log4shell-pcaps`, `chrissanders/packets`, `automayt/ICS-pcap`, `markofu/pcaps`
   - Datasets with labelled attacks: CIC-IDS2017/2018, CIC-DDoS2019, TII-SSRC-23, UNSW-NB15, CTU-13 (large: download one day/one scenario, then trim)

   Labelled-dataset pitfalls — check before trusting a label:
   - CIC-IDS2017 has labelling errors: a victim response before the attacker's packet, empty payloads, start-up/teardown and time-window contamination; some scan windows are missing from both the PCAP and the CSV. A corrected release exists — search for it before using the original labels. Its CSV timestamps are local capture time (Fredericton, NB — Atlantic Daylight, UTC-3 in July 2017) and day-first: pass `--ts-offset 3` to `flow_metrics.py` and mind the ambiguous d/m cells it warns about. The times are also 12-hour with no AM/PM marker — an afternoon flow carries hour 1-7 (Matejek et al., TMLR 03/2025, app. A.3 adds 12 when hour < 8), so a cell `7/5/2017 3:30` for 15:30 parses as 03:30, 12 h off: `flow_metrics.py` warns on slashed cells that parse with hour ≤ 8 but never rewrites them — pre-correct the CSV (add 12 to those hours) before scoring.
   - TII-SSRC-23 scan labels need manual refinement, and its UDP-scan datagrams can carry destination port 0 — an `udp.dest_port != 0` guard keeps a port-equality condition honest.
   - CIC-DDoS2019 keeps the attacker and victim IPs fixed while ports vary: a rule that matches one fixed IP pair measures itself, not the attack.
   - Over-aggressive trimming can cut packets the attack needs — keep the handshake and the full scan/flood window.
3. **Lab generation through cyberlab** (`references/lab-traffic.md`), for every variant, even one an external trace already covers: plan the mission (variant, protocol, what each trace must show); cyberlab builds the lab, e.g. a vulnerable server image from Vulhub (`github.com/vulhub/vulhub/tree/master/<product>/<CVE-id>`) with the published PoC stripped to the bytes a detector needs, or a tool-based generator for protocol-level attacks (scans, floods, malformed fields).
4. **None available** (no external trace and no lab): continue only if the user accepts that detection stays UNTESTED. The final report then says so in its first line.

## Benign traffic (false-positive check)

Always test against at least one benign pcap that contains the **same protocol** without the attack: pick from `check/pcap` (`http_1flow_p30.pcap` for HTTP, `2.ssh.pcap` for SSH, ...) or the `benign.pcap` cyberlab captures from the same lab server. A benign pcap of another protocol is no substitute for it — say so if that is all you have.

**Default benign set, required too.** Every attack mission also runs the rule on cyberlab's default benign set (`references/lab-traffic.md` → *Default benign set*): the scenario traces of the shared `benign-noise` lab (Windows-style keep-alives, TLS retries and resets, browser/CDN bursts, DNS, RDP, SMB, internet scanning), filtered by the rule's class with that section's table. They are cross-protocol on purpose: they hold the noise of real networks that a tidy same-protocol trace lacks (montimage-projects/cyberlab#53). Each attached scenario is required false-positive evidence (0 alerts); record the attached and excluded ones under `## Benign scenarios` in `research.md`. They are lab traffic: never tune a rule on the US26 or CIC-IDS2018 evaluation captures.

## Trimming a pcap for `check/pcap`

Committed pcaps stay small (the whole `check/pcap` is under 1 MB). Keep only the attack flow plus its handshake:

```bash
tshark -r big.pcap -Y 'ip.addr==10.0.0.5 && tcp.port==8080' -w trimmed.pcap   # display filter
editcap -r big.pcap trimmed.pcap 1200-1350                                     # or a packet range
capinfos -c -s trimmed.pcap                                                    # target < 200 KB
```

Re-run `scripts/test_rule.sh` on the trimmed file: trimming can drop the context event of a multi-event rule.

## Safety

- Download pcaps and PoC source only; never execute downloaded binaries or malware.
- Run PoCs only against your own lab containers on an isolated Docker network — never against a host you do not own.
- Strip or replace real victim data (credentials, personal data) before committing a pcap; prefer lab captures for `check/pcap` when the public pcap holds third-party data.
