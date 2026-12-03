# Research and evidence

Read this in Step 2. It lists where to get attack facts and prior art, and the evidence policy for test traces. Every indicator written into `research.md` cites a source by URL or file path.

## Attack facts

| Input | First call | Then read |
|---|---|---|
| CVE id | `scripts/fetch_intel.py CVE-YYYY-NNNN` (cve.org API, falls back to NVD) | the advisory and one PoC from the printed "likely PoC" references; the vendor patch diff when the payload shape is unclear |
| ATT&CK technique `T1234[.001]` | `scripts/fetch_intel.py T1234` | the technique's Procedure Examples and Detection section; the network data components |
| CAPEC id | `scripts/fetch_intel.py CAPEC-123` | the "Execution Flow" section |
| Plain text | no script | the protocol RFC/spec section the attack abuses; a public write-up naming the tool used |

**ATT&CK and CVE ids, for every input.** Whatever the input, find the attack's MITRE ATT&CK technique and CVE ids and record them under `## References` in `research.md`, each with the page that confirms it, or `none found — searched: <where>` (`references/attack-signal.md` → *Finding the references*). An id input or a fetched advisory often names them; for a plain-text input, look the behaviour up on attack.mitre.org and the vulnerability on cve.org or NVD, and confirm a candidate with `scripts/fetch_intel.py <id>`. Never an id from memory.

**CAPEC ids, optional.** `scripts/fetch_intel.py <T-id> --capec` lists the CAPEC attack patterns mapped to a technique, and `scripts/fetch_intel.py <CVE-id> --capec` those linked to the CVE's CWE ids. Each is a candidate: keep it under `## References` only when its page (`scripts/fetch_intel.py CAPEC-<n>`) describes this attack, else record `CAPEC: none found — searched: <where>`. CAPEC covers floods and scans poorly, so `none found` is common; the lookup never blocks the run.

Extract **network-observable indicators** only: protocol and port, direction (client → server), message type, the buffer the bytes land in (URI, header, body, raw payload), byte patterns and their position, order of messages, counts and time windows. Host-only indicators (process names, registry keys, file hashes on disk) cannot be detected by Suricata — list them under "not detectable on the wire".

Use `curl -sL <url>` to read pages. When the network is unavailable, say so in `research.md`, continue from the user's description, and mark the affected indicators `unverified`.

## Prior art

`references/existing-work.md` part 1 says where to search, how to record each match in `## Existing rules`, and what counts as covering the same attack. Step 6 searches again once the rule exists and runs the closest match on the same traces.

- The rules repo: `grep -ril <keyword> rules/` — an existing rule may already cover a variant.
- Rulesets the user has locally (ET Open, Suricata Traffic ID, Snort community rules for prior art only): `grep -i '<CVE-id>\|<keyword>' <path>/*.rules`. Use them to learn which buffer and anchor experts chose. **Cite, never copy**: those rules carry their own licences (GPL for community rules) and their sids are outside the local range. Write the new rule from the indicators.
- Never download and run a ruleset updater; read rule text only.

## Evidence policy — cyberlab traces are the test traces

Every `--attack` and `--benign` trace given to `test_rule.sh` comes from a cyberlab mission (`references/lab-traffic.md`), with its `out/<trace>.provenance.json` sidecar and a passing `out/verify.json` entry. `test_rule.sh` rejects any other pcap for those flags (`FAIL provenance`).

Public or repo pcaps are **external traces**: search for them anyway and record each one under `## External traces` in `research.md` (`references/existing-work.md`). Sources: (Wireshark SampleCaptures https://wiki.wireshark.org/SampleCaptures, NETRESEC https://www.netresec.com/?page=PcapFiles, Malware-Traffic-Analysis.net — pcaps only, never extract or run binaries): pass them as `--extra` for additional evidence. They are reported per trace with URL and SHA-256, never counted as detection proof, and never committed to `tests/`.

## Benign traffic (false-positive check)

The benign trace is the cyberlab `benign.pcap` of the **same protocol and server** as the attack, without the attack (e.g. one successful FTP login, a normal HTTP request set). A benign trace of another protocol is no substitute for it — say so if that is all you have.

**Default benign set, required too.** Every attack mission also runs the rule on cyberlab's default benign set (`references/lab-traffic.md` → *Default benign set*): the scenario traces of the shared `benign-noise` lab (Windows-style keep-alives, TLS retries and resets, browser/CDN bursts, DNS, RDP, SMB, internet scanning), filtered by the rule's class with that section's table. They are cross-protocol on purpose: they hold the noise of real networks that a tidy same-protocol trace lacks (montimage-projects/cyberlab#53). Each attached scenario is required false-positive evidence (0 alerts); record the attached and excluded ones under `## Benign scenarios` in `research.md`. They are lab traffic: never tune a rule on the US26 or CIC-IDS2018 evaluation captures.

## Safety

- Download pcaps and PoC source only; never execute downloaded binaries or malware.
- Exploits run only in cyberlab's isolated lab against its own containers; cyberlab strips harmful PoC parts (reverse shells, persistence, exfiltration).
- Suricata runs with `--network none`; it never touches a real network.
