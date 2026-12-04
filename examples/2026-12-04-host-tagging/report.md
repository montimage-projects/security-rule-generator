# Host-tagging rule patterns (#96) — MMT rules 300–303, Suricata sids 1095001–1095003

**Result: PARTIAL** — two mmt-security rule files, each a detecting property plus a tag property with its own id that share a bounded tag table (`mmt-rules/300.mac_tag_frame_binding.xml`: 300 + 301, tag by MAC; `mmt-rules/302.ip_tag_mirai_scan.xml`: 302 + 303, tag by IPv4 address), and three Suricata 7 rules (`rules-suricata/`: detector 1095001 with `xbits:set … expire`, tag rules 1095002 from / 1095003 to the host). Every MMT property compiles with `-Werror` and passes `test_rule.sh` (and `--valgrind`) on its cyberlab lab capture and benign twin; every Suricata rule passes `test_rule.sh`. On both labs one detection is followed by tagged traffic from the same host, the bystander stays untagged, and the tag stops after a short expiry (`check_tags.py`). PARTIAL because: six of the seven default benign-set traces are shorter than rule 300's 8 s learning window (its 0 alerts there prove nothing, as for #95); the Suricata tag rules miss a varying number of tagged packets near a short expiry (see *Uncertainty*); the tag table's full path (overflow) is not exercised.

The reference doc is `skills/mmt-rule-generator/references/host-tagging.md`; its excerpts are checked against these rule files by `selftest.sh` (`ht-snippets`, `ht-drift`). Motivation: the Kitsune benchmark (`examples/2026-12-02-kitsune/report.md` §4–§6) labels the consequences of ARP MitM, Video Injection, Active Wiretap and Mirai, which a signature on the attack act misses. Validation here is on cyberlab labs only; no rule was run on the Kitsune execute parts, and the post-hoc upper bounds quoted in #96 are not re-measured.

## Environment

- MMT: Linux host `lg-remote` (MMT is never built or run on macOS), mmt-security-tii checkout at `a78a4fd`, MMT-DPI `libmmt_core.so` 1.10.3 (fdaaed7b), valgrind 3.22.0; `test_rule.sh` and the other scripts from this branch's `skills/mmt-rule-generator/scripts/`. Command: `lab/mmt/run_tests.sh` (W=`~/experiments/host-tagging`); its full output, run with `VG=--valgrind`, is `lab/mmt/test-results.txt`.
- Suricata: `skills/suricata-rule-generator/scripts/suricata.sh` (pinned `jasonish/suricata:7.0.17`) on macOS with Docker. Command: `N=<benign-noise out/> lab/suricata/run_tests.sh`; output `lab/suricata/test-results.txt`.
- cyberlab: a clone of montimage-projects/cyberlab at `46e3c15` (cyberlab 1.8.0, Docker 29.10.1, Compose 5.8.1, `cyberlab doctor` PASS). Both labs are copies kept in this bundle (`lab/mmt/cyberlab/`), made with `cyberlab new … --from arp-binding-baseline` and `--from mirai-telnet` and changed as *Traces* says; `cyberlab check` and `run` print `RESULT PASS` for every trace. The default benign set is the #95 `benign-noise` lab output, attached by path.
- Ids: `next_rule_id.sh --check` prints `FREE` for 300–303 in mmt-security-tii, and no example bundle uses them. Suricata sids 1095001–1095005 continue the per-bundle series after 1094xxx (`examples/README.md`); 1095004/1095005 are the `noalert` helpers.
- DPI attributes: `dpi_lookup.py check ethernet.src ethernet.dst ip.src ip.dst tcp.flags tcp.dest_port tcp.seq_nb meta.utime meta.packet_index` → 9/9 found.

## Engine check: shared statics, file order, ARP frames

A probe file with three properties (`lab/mmt/engine-probe/904.probe_tag.xml`, output `probe-output.txt`) on the #95 arp-binding-baseline attack trace (200 frames, 20 ARP, 17 ARP replies): property 904 stores the source MAC of each ARP reply, 905 checks `ethernet.src`, 906 receives `ip.src` and `ethernet.src`.

| Count | Value | Finding |
|---|---|---|
| 905 hits on the stored MAC | 76 | properties of one file share their embedded statics |
| 904 before 905 on one packet / after | 17 / 0 | properties run in file order: the detector goes first |
| 906 calls | 180 of 200 frames (the 20 ARP frames missing) | an event naming `ip.*` is not evaluated on ARP: the MAC tag property names `ethernet.*` and `meta.*` only |

Because a tag set on a packet is visible to the tag property on the same packet, each detection stores its packet index and the tag property accepts only a strictly later packet: no packet carries both alerts.

## Checks

| Check | Command | Result |
|---|---|---|
| compile `-Werror`, lint, rule_info, 4 property ids, `--valgrind` | `test_rule.sh` (`run_tests.sh` step 2) | PASS ×4 |
| attack ≥ 1 and own benign twin 0 alerts | `run_tests.sh` step 2 | RESULT PASS ×4 |
| default benign set, attached scenarios 0 alerts | `run_tests.sh` step 2 (300/301: all 7; 302/303: 6, `internet-scan` excluded as a scan rule) | PASS; 300/301 informative only for `win-keepalive` (the others are shorter than the window) |
| excluded scenario and learn-on-first-half runs | `run_tests.sh` step 3 | 0 alerts for every id and scenario |
| tagged frames = frames touching the host within TAG_SECS of its last detection; bystanders untagged; no frame with both alerts | `check_tags.py` (`run_tests.sh` step 4), default TTL and TAG_SECS=3 | RESULT PASS ×6 |
| Suricata: rule shape, lint, provenance, attack ≥ 1, benign twin and 6 attached scenarios 0 | `suricata-rule-generator/scripts/test_rule.sh` (`lab/suricata/run_tests.sh` step 1) | RESULT PASS ×3 |
| Suricata: one combined replay, tag checks at expire 300 and expire 3 | `lab/suricata/run_tests.sh` steps 2–4 | RESULT PASS ×6 (misses reported, see *Uncertainty*) |
| doc excerpts verbatim | `check_doc_snippets.py --doc …/host-tagging.md` in `selftest.sh` | PASS (8 excerpts) |
| header comments | `check_attack_signal.py --report report.md --rule …` | RESULT PASS |

## Results per trace

### Traces

| Lab / trace | Frames | Duration | sha256 | What it holds |
|---|---|---|---|---|
| `arp-tag/attack.pcap` | 539 | 32.7 s | `30a81ca5a64f` | #95's ARP-poisoning MitM (victim .10, peer .20, attacker .30 / `02:…:30`) plus a bystander (.40 / `02:…:40`) streaming to the victim for the whole run, and a quiet tail: ≥ 5 s after the poisoned stream ends the attacker announces its own binding and probes the victim |
| `arp-tag/benign.pcap` | 543 | 31.9 s | `adc2fcf8bd9f` | same hosts, streams and tail, no poisoning |
| `mirai-tag/attack.pcap` | 641 | 29.8 s | `32a9b553d63f` | cyberlab `mirai-telnet` reimplementation: infected host .226 sends 26 scanner SYNs (seq = destination), brute-forces telnet (2 failures, then admin/admin), and logs in again after ≥ 5 s of quiet; bystander .253 logs in before and after |
| `mirai-tag/benign.pcap` | 326 | 18.2 s | `4811360b724d` | same two hosts, ordinary logins only |

`arp_mitm.py` gains a `TAIL_SECONDS` tail and `docker-compose.yml` a `bystander` service; `mirai_reimpl.py` is unchanged and `host_run.sh` chains its modes. Each lab's `expect.json` checks the bystander's frames after the attack starts, that the bystander never exchanges a frame with the attacker, and the quiet gap (`after_filter` + `after_min: 5`).

### Alerts per id (MMT, both rule files loaded, `run_tests.sh` step 5)

| Run | 300 | 301 | 302 | 303 |
|---|---|---|---|---|
| arp-tag attack | 72 | 18 | 0 | 0 |
| arp-tag attack, `MMT_SEC_MACTAG_TAG_SECS=3` | 72 | 11 | 0 | 0 |
| arp-tag benign | 0 | 0 | 0 | 0 |
| mirai-tag attack | 0 | 0 | 26 | 209 |
| mirai-tag attack, `MMT_SEC_IPTAG_TAG_SECS=3` | 0 | 0 | 26 | 74 |
| mirai-tag benign | 0 | 0 | 0 | 0 |

- **arp-tag, tag by MAC.** The first detection is frame 220 (the first relayed frame); `check_tags.py` also requires a tag alert on a non-detecting frame after it. Of the 18 tag alerts, 14 are ARP frames from the attacker MAC: 11 forged replies sent after the first detection and the 3 gratuitous ARPs of its tail; the other 4 are its tail ICMP probe and the victim's replies. The bystander's MAC and the victim's MAC each exchange 230 frames after the first detection without touching the attacker MAC; none is tagged. The peer's MAC (`02:…:20`) is not in the capture after frame 216: the capture runs in the victim's namespace and, once poisoned, the peer sends to the attacker, so the peer's own frames cannot be checked here. With TAG_SECS=3 the 7 tail frames are no longer tagged (they come ≥ 5 s after the last detection) and the 11 ARP frames still are.
- **mirai-tag, tag by IP.** The first detection is frame 103. 209 tag alerts = every packet from or to .226 after it that is not a scanner SYN: the victim's answers to the scan, the brute force and the later login. The bystander exchanges 256 frames with the victim after the first detection; none is tagged. With TAG_SECS=3, 74 tag alerts and 135 later packets of .226 untagged.

### Suricata (`lab/suricata/test-results.txt`)

| Run | 1095001 | 1095002 (from) | 1095003 (to) |
|---|---|---|---|
| mirai-tag attack, three rules together | 26 | 138 | 96 |
| mirai-tag attack, expire 3 copies | 26 | 42 | 24 |
| mirai-tag benign | 0 | 0 | 0 |

At expire 300, `check_tags.py` finds the 113 non-detecting packets from .226 all tagged by 1095002 and the 96 packets to it by 1095003; 25 of the 26 detecting SYNs also carry a 1095002 alert (Suricata may fire the tag on the detecting packet; the count varies by run). The bystander's frames are never tagged. At expire 3 no tag alert falls past the expiry, but 18 of the 37 packets from .226 inside it miss their 1095002 alert and 13 of 37 their 1095003 alert in this run; earlier runs of the same trace missed between 2 and 18 per rule (see *Uncertainty*).

## Sensitivity (mutations in `run_tests.sh` step 6 and `lab/suricata/run_tests.sh` step 5, never committed)

| Mutation | Check that fails |
|---|---|
| 300: `pkt_index >= s->pkt_index` (guard dropped) | both alerts on the 72 detecting frames |
| 300: no `em_tag_set` call | 18 tagged frames missing |
| 300: expiry ignored, TAG_SECS=3 | 7 extra tag alerts (the tail) |
| 300: tag the source MAC whichever side deviated | the victim's MAC is tagged: 230 bystander frames tagged |
| 302: tag `ip.dst` | the victim is tagged: 256 bystander frames tagged |
| 1095002: `xbits:isset` on a misspelt name | attack 0 alerts (lint still passes) |
| 1095001 without `expire`, tag helper expire 3 | 76 extra tag alerts |

## Uncertainty

- Suricata tag rules are less exact than the MMT pair: the tag can fire on a detecting packet and a tagged packet can miss its alert; at expire 3 a tag rule missed between 2 and 18 of 37 tagged packets across four runs of the same trace, and the counts change between runs at expire 300 too (137 or 138 for 1095002). This is consistent with the replay's 10 worker threads sharing the host table, but the cause is inferred: `suricata.sh` fixes the runmode, so a single-threaded run was not tried. At expire 300 every miss seen was a detecting SYN; `check_tags.py` gates that tagged traffic follows the detection and that no tag is extra, and reports misses without failing.
- Suricata 7.0.17 runs an `alert ip … (xbits:isset …)` rule once per flow and direction (30 alerts instead of 138); the rules add `ttl:>0` to make them packet rules. The current Suricata documentation lists `isset` as turning a rule into a packet rule, so the workaround may be unneeded on later versions.
- Not tested: the full-table path (each lab tags one host); mmt-probe deployment (`security.rules-mask` splitting the pair across threads, `security.ignore-remain-flow` skipping the rest of a detected flow); IPv6.
- Default benign set: informative for 300/301 only on `win-keepalive` under the default window (above); the learn-on-first-half runs give 0 alerts everywhere, so the tag properties never saw a detection there.
- Kitsune: Mirai's labelled packets are ARP broadcasts with no IP; the IP pair (302/303) and Suricata cannot tag them, the MAC pair can, but no detector here tags a Mirai host by MAC.
- Catalog: this run is mapped (`ATTACK_OF` and a `host-tagging` entry in `landing-page/data/attack-references.json`). The catalog build fails on `main` for `2026-12-03-cic-ids2017`, which has no mapping; with that gap stubbed, `build-catalog.mjs` exits 0 and lists rules 300, 302 and 1095001–1095003. The catalog shows the first property of an MMT file, so tag ids 301 and 303 have no entry of their own.

## Decision

Approve the reference doc, the skill changes and the rules as tested templates. They are examples for the generator, not proposed for the mmt-security `rules/` directory or a Suricata ruleset.

## How the attack works and how the rule detects it

### Rules 300 and 301 — ARP MitM attacker tagged by MAC

**Attack.** The attacker sends ARP replies that bind the victim's and the peer's IPv4 addresses to the attacker's MAC, relays their frames, and keeps sending from that MAC (more forged replies, its own traffic). In the lab it poisons both caches every 0.7 s after an 8 s direct baseline, relays the UDP stream in userspace, and later announces its own binding and probes the victim.

**Signal.** Rule 300 is rule 296's learned frame binding: an IPv4 frame whose `(ip.src, ethernet.src)` or `(ip.dst, ethernet.dst)` binds an IP seen in the learning window to a MAC never seen for it. The deviating side's MAC is the attacker's; rule 300 tags it. Rule 301 alerts on every later frame, ARP included, whose `ethernet.src` or `ethernet.dst` holds a live tag. It is distinctive because the forged binding names the attacker's MAC, and the frames it sends afterwards need no signature of their own.

**Rule logic.** Two delay-0 `THEN` properties in one file. 300: event 1 an IPv4 frame between two addresses, event 2 `em_frame_binding_tag` (learning window and binding table of rule 296, then `em_tag_set` on the deviating MAC with `now + TAG_SECS` and the packet index). 301: event 1 any frame (`meta.packet_index > 0`), event 2 `em_mac_tagged` (live tag set at an earlier packet). Tag table: 1024 slots, 75 % cap, lazy expiry, overflow logged in `on_unload`; `MMT_SEC_MACTAG_TAG_SECS` (300), `MMT_SEC_MACTAG_LEARN_*` as rule 296.

**Look-alikes.** Whatever rule 296 confuses with poisoning (a replaced NIC, a VM migration, a failover) becomes a tagged host for TAG_SECS. A tag on a router's MAC would tag every routed host.

**Evasions.** Poisoning inside the learning window (no detection, no tag); changing MAC after the detection; waiting out TAG_SECS between bursts.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1557/002/ — how ARP cache poisoning and the relay work
- Detection: https://attack.mitre.org/techniques/T1557/002/ — detection by inconsistent IP-to-MAC mappings
- Detection: https://arxiv.org/abs/1802.09089 — Kitsune (NDSS 2018) labels every packet of the attack's consequences, which a host tag follows

**References.**
- ATT&CK: T1557.002 https://attack.mitre.org/techniques/T1557/002/ — Adversary-in-the-Middle: ARP Cache Poisoning
- CAPEC: CAPEC-94 https://capec.mitre.org/data/definitions/94.html — Adversary in the Middle (AiTM)
- CVE: none found — searched: the ATT&CK T1557.002 page, the cyberlab lab references; ARP poisoning exploits no vulnerability

### Rules 302 and 303 — Mirai-infected host tagged by IP (Suricata 1095001, 1095002, 1095003)

**Attack.** A Mirai-infected device scans for telnet with raw SYNs to port 23 (2323 for every tenth), brute-forces the servers it finds with its default credential table, and keeps talking to the network. In the lab a reimplementation of that wire behaviour scans the victim, brute-forces it and logs in again later.

**Signal.** Rule 302 is rule 263's scanner fingerprint: a SYN-only segment to 23/2323 whose sequence number equals the destination IPv4 address (scanner.c sets `tcph->seq = iph->daddr`). It tags `ip.src`, the infected host. Rule 303 alerts on every later IPv4 packet from or to a tagged address. The Suricata pair does the same with `xbits:set,mirai_infected,track ip_src,expire 300` on the sid 1000010 fingerprint and `xbits:isset` with `track ip_src` (1095002) or `ip_dst` (1095003). Distinctive because a normal stack picks a random initial sequence number.

**Rule logic.** Two delay-0 `THEN` properties in one file. 302: event 1 a SYN to 23/2323, event 2 `em_scan_tag` (fingerprint, then `em_tag_set` on `ip.src`, never 0.0.0.0). 303: event 1 an IPv4 packet between two addresses, event 2 `em_ip_tagged`. Same tag table with 4-byte keys; `MMT_SEC_IPTAG_TAG_SECS` (300).

**Look-alikes.** None known for the fingerprint (1 in 2^32 by chance); a tag on a NATed address tags every host behind it.

**Evasions.** A scanner that randomises its sequence numbers is not detected, so not tagged; an infected host that changes address after its scan.

**Sources.**
- Attack: https://github.com/jgamblin/Mirai-Source-Code/blob/master/mirai/bot/scanner.c — scanner ports, seq = daddr, credential table
- Detection: https://docs.suricata.io/en/suricata-7.0.0/rules/xbits.html — host-scoped xbits with track and expire
- Detection: https://arxiv.org/abs/1802.09089 — Kitsune labels everything after Mirai infects a device

**References.**
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery; T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Password Guessing
- CAPEC: CAPEC-49 https://capec.mitre.org/data/definitions/49.html — Password Brute Forcing
- CVE: none found — searched: the Mirai scanner.c mirror, the ATT&CK T1046 and T1110.001 pages; Mirai uses default credentials, not a vulnerability
