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

## Dataset labelling — check it before choosing the rule shape

Use this when the target is a labelled dataset: the rule must score on the dataset's labels (Kitsune, CIC-IDS2017, UNSW-NB15, …), not only detect the attack on a lab trace. A rule scores only on the packets it can see, and a dataset may label other packets. In the Kitsune benchmark (`examples/2026-12-02-kitsune/report.md` §5–§6), no ARP packet of the ARP MitM capture is labelled: the labels mark the relayed camera traffic. 86% of the Mirai labels are ARP broadcasts from the infected device, Video Injection and Active Wiretap label every relayed packet, and the SYN DoS labels mark one HTTPS session.

**Classify from the paper and the documentation only.** Read the dataset's paper and its documentation (README, data card, labelling section) and decide what a label marks. Never open the dataset's label files (CSV, label column) or its evaluation captures to infer the labelling: reading them to pick a shape tunes the rule on the evaluation data. When the paper and documentation do not say, the class is `unknown`.

| Class | A label marks | Kitsune example (report §5) | Rule shape |
|---|---|---|---|
| `attack packets` | the packets that carry the attack | OS Scan, SSDP Flood | a packet signature |
| `whole session` | every packet of a session that holds the attack | SYN DoS (one HTTPS session) | a packet signature on the attack packet, scored per flow, not per packet; record that it marks fewer packets than the label |
| `host period` | everything a host sends or receives during a period, e.g. after infection | Mirai | an incident rule (one alert for the attack act) plus host tagging, below |
| `relayed traffic` | the traffic a man in the middle forwards | ARP MitM, Video Injection, Active Wiretap | an incident rule plus host tagging, below |
| `unknown` | the paper and documentation do not say | — | a packet signature; record the sources searched |

The Kitsune column only shows what each class looks like. It was measured afterwards from Kitsune's labels and captures (report §5), and Kitsune's documentation does not state its labelling. Never take a class from this column: on a real Kitsune run the class comes from the paper and documentation like any other dataset's, which makes it `unknown` when they say nothing.

**Host tagging in Suricata** (`references/rule-syntax.md` → *Host tagging with xbits*): `xbits` with `track ip_src`/`ip_dst` and an `expire` covers `host period` for IP traffic only: the host's ARP frames (most of Kitsune's Mirai labels) stay unmatched, and the report says so. `relayed traffic` keeps the victims' IP addresses, and only the attacker's MAC marks it, which Suricata cannot track: GAP for the tagging part (`references/feasibility.md`, *Known limits*). Ship the incident rule, say in the report that the relayed traffic stays unmatched, and point the user to `/mmt-rule-generator` (it tags by MAC).

**Record it.** Under `## Dataset labelling` in `research.md`: the class, the sentence of the paper or documentation that decides it, with its URL or path, and the rule shape. In `$WORK/brief.md`, one line: `Dataset labelling: <class> — <source> → <rule shape>`, or `Dataset labelling: not a labelled dataset` when the target is no labelled dataset. The report repeats that line (`references/final-report.md`).

## Constants come from the source

A rule keyed on a lab artefact passes every lab gate and misses the real attack. In US26 batch 3 the FakeTLS lab sent an all-zero ServerHello random where the tool's `server.go` fills it with random bytes, and a Suricata rule keyed on the zeros (montimage-projects/security-rule-generator#132). The writer who checked each constant against the tool source avoided that trap and three more (a stager URI length, a default User-Agent, certificate names).

- **Every matched constant has a source.** A string, byte sequence, length, port, header value, URI or certificate field the rule matches comes from the tool's or exploit's code, a protocol specification or an advisory, fetched in this run. Record each under `## Constants` in `research.md`: `<constant> — <source URL>#L<line> (or "line <n>") — <what the source does with it>`.
- **`lab-only`.** A constant seen only in a lab trace is labelled `lab-only`, with a justification: why it should hold outside this lab. Name it as a weak point under Look-alikes or Evasions. A field the source fills at random is never a constant, whatever the lab shows.
- **Lab and source disagree: follow the source.** Key the rule on what the source produces, not on the lab bytes. Record the disagreement in the report's Deviations (constant, lab value, source value, source URL and line) and tell the lab owner: a note in the lab's `mission.md` and, for a cyberlab template, an issue (montimage-projects/cyberlab#78 asks reimplementation labs to assert documented constants against the source). Never fit the rule to the lab.
- **In the rule file.** The header's `Constants:` line gives the sources in short (`references/attack-signal.md` → *In the rule file*). `check_attack_signal.py` prints `WARN` when the `Signal:` line names constants and no `Constants:` line cites them, or when an entry has no URL, no line or no reason for `lab-only`. A WARN never fails the check; fix it before Step 8 anyway.

## Benign traffic (false-positive check)

The benign trace is the cyberlab `benign.pcap` of the **same protocol and server** as the attack, without the attack (e.g. one successful FTP login, a normal HTTP request set). A benign trace of another protocol is no substitute for it — say so if that is all you have.

**Default benign set, required too.** Every attack mission also runs the rule on cyberlab's default benign set (`references/lab-traffic.md` → *Default benign set*): the scenario traces of the shared `benign-noise` lab (Windows-style keep-alives, TLS retries and resets, browser/CDN bursts, DNS, RDP, SMB, internet scanning), filtered by the rule's class with that section's table. They are cross-protocol on purpose: they hold the noise of real networks that a tidy same-protocol trace lacks (montimage-projects/cyberlab#53). Each attached scenario is required false-positive evidence (0 alerts); record the attached and excluded ones under `## Benign scenarios` in `research.md`. They are lab traffic: never tune a rule on the US26 or CIC-IDS2018 evaluation captures.

## Safety

- Download pcaps and PoC source only; never execute downloaded binaries or malware.
- Exploits run only in cyberlab's isolated lab against its own containers; cyberlab strips harmful PoC parts (reverse shells, persistence, exfiltration).
- Suricata runs with `--network none`; it never touches a real network.
