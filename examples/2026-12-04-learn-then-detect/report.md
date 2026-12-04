# Learn-then-detect rule patterns (#95) — rules 295–299

**Result: COMPLETE** — five learn-then-detect mmt-security rules (`mmt-rules/295–299`), one per pattern variant of `skills/mmt-rule-generator/references/learn-then-detect.md`: IP–MAC binding (295 ARP, 296 IPv4 frames), new peer (297), new port (298) and per-host rate baseline (299). Each compiles with `-Werror`, passes `test_rule.sh` on a cyberlab baseline-then-deviation lab capture and its benign twin, including the ARP-poisoning MitM lab `arp-binding-baseline`, and passes with `--valgrind`. Limit: most default-benign-set scenario traces are shorter than the 8 s learning window, so their 0 alerts under the default window prove little; a learn-on-first-half run covers them (*Default benign set* below).

Motivation: the Kitsune benchmark (`examples/2026-12-02-kitsune/report.md` §4–§6) found our blind rules trail Kitsune on six of nine attacks, partly because Kitsune learns the network from its first benign packets and our rules learn nothing. Validation here is on cyberlab labs only, never on the Kitsune execute parts. The post-hoc upper bound quoted in #95 comes from `examples/2026-12-02-kitsune/evidence/scripts/whatif.py` (committed with this work, unchanged, labelled post-hoc; its output is `evidence/whatif.parts`): ip→MAC learned on the train part gives Video Injection binary AUC 0.888 (TPR 0.777, FPR 0.0002) and ARP MitM 0.509. No Kitsune re-run of rules 295–299 was made.

## Environment

- Linux host `lg-remote` (MMT is never built or run on macOS): mmt-security-tii checkout at `a78a4fd` (`compile_rule`, `mmt_sec_standalone`, `rule_info`), MMT-DPI `~/mmt-latest/dpi`, DPI header generated with MMT-DPI v1.10.3 (fdaaed7b); `test_rule.sh` and the other scripts from this branch's `skills/mmt-rule-generator/scripts/`.
- cyberlab: a clone of montimage-projects/cyberlab at `43630bd` on the same host (Docker 29.9.3, Compose 5.7.0, `cyberlab doctor` all PASS). Templates `arp-binding-baseline`, `multi-client-baseline` and `benign-noise` used unchanged; `new-peer` is a copy of `multi-client-baseline` with two modes (see *Traces*).
- Commands: `lab/mmt/run_tests.sh` (W=`~/experiments/learn-then-detect`); its full output, run with `VG=--valgrind`, is `lab/mmt/test-results.txt`.
- Rule ids 295–299: the example bundles use up to 294 (`grep property_id examples/`), and `next_rule_id.sh --check` prints `FREE` for 295–300 in the mmt-security-tii checkout.
- DPI attributes: `dpi_lookup.py check arp.ar_op arp.ar_sip arp.ar_sha ethernet.src ethernet.dst ip.src ip.dst tcp.flags tcp.dest_port udp.dest_port meta.utime meta.packet_index` → 12/12 found.

## Engine check: one event-2 call per packet in a delay-0 rule

`src/lib/rule_verif_engine.c` runs a rule through `_process_single_packet` when `fsm_is_verifying_single_packet()` (`src/lib/mmt_fsm.c`) holds: exactly two events and a zero-delay first transition. `fsm_handle_single_packet` evaluates event 1, and event 2 on the same packet only when event 1 matched. Measured with two probe rules (`lab/mmt/engine-probe/901.probe_delay0.xml`, `902.probe_delay1.xml`) whose `em_` functions count their calls and print the counts from `on_unload()`, on `arp-binding-baseline.attack.pcap`:

| Probe | event-1 calls | event-2 calls | tshark `udp.dstport==5000` |
|---|---|---|---|
| 901, `delay_max="0"` | 91 | **91** | 91 |
| 902, `delay_max="1"` | 91 | **346** | 91 |

So a learning `em_` belongs in a delay-0 rule (one call per packet) and never in a rule with `delay_max > 0` (one call per pending instance, 3.8× here). The generated C keeps the expression order with C short-circuit (`return ((_udp_dest_port == 5000) && (em_count2(_meta_utime , _ip_src) == 1));`), and `on_unload()` runs at the end of the standalone run. Rules 295–299 all use `delay_max="0"` with the `em_` call alone in event 2.

## Checks

| Check | Command | Result |
|---|---|---|
| compile `-Werror`, lint, rule_info, 5 rules | `test_rule.sh` (in `run_tests.sh` step 2) | PASS ×5 |
| attack ≥ 1, own benign twin 0 alerts, attached benign-noise scenarios 0 alerts | `run_tests.sh` step 2 | RESULT PASS ×5 |
| memory | the same runs with `VG=--valgrind` (`valgrind --error-exitcode=99`) | runtime PASS on every pcap |
| packet-count window (`LEARN_MODE=pkts`) | `run_tests.sh` step 5 | RESULT PASS ×5, same alert counts as the 8 s window |
| all five rules loaded together | `run_tests.sh` step 7 (matrix) | each lab trace alerts only its own rule |
| doc excerpts match the tested rules | `examples/2026-12-04-learn-then-detect/scripts/check_doc_snippets.py` (also run by `selftest.sh`) | RESULT PASS (10 excerpts) |
| attack-and-signal explanation | `check_attack_signal.py --report report.md --rule mmt-rules/29{5..9}.*.xml` | RESULT PASS |

## Results per trace

All traces are `lab capture` (cyberlab `run`, `RESULT PASS (0 failed check(s))` each); sha256, frames, server images and digests are in `lab/mmt/cyberlab/<lab>/out/<trace>.provenance.json`, and the trace copies used in the tests are `lab/mmt/pcap/<lab>.<trace>.pcap`.

| Rule | Attack trace (frames, sha256) | Alerts | Benign twin (frames, sha256) | Alerts |
|---|---|---|---|---|
| 295 ip_mac_binding_arp | arp-binding-baseline `attack.pcap` (200, `598f80603bce0543…`) | 11 | `benign.pcap` (213, `8f83786d05eaac71…`) | 0 |
| 296 ip_mac_binding_frame | arp-binding-baseline `attack.pcap` | 74 | `benign.pcap` | 0 |
| 297 new_peer | new-peer `new-peer.pcap` (550, `1406c8481d24f999…`) | 1 | `new-peer-benign.pcap` (650, `79da32b0d0863d61…`) | 0 |
| 298 new_port | multi-client-baseline `new-port.pcap` (790, `c0fee55004cfcaae…`) | 1 | `new-port-benign.pcap` (650, `4eb83fd581a5b9fe…`) | 0 |
| 299 host_rate_baseline | multi-client-baseline `rate-spike.pcap` (1050, `952083f7ed05737f…`) | 8 | `rate-spike-benign.pcap` (650, `c3c9f4e411521298…`) | 0 |

What the alerts are: 295 fires on each of the 11 forged ARP replies (sender 192.0.2.20 at the attacker's 02:00:00:00:00:30, from t = 10.0 s, after the window); 296 fires on the 74 relayed frames whose source or destination binding is the attacker's MAC; 297 fires once, on client-b's first SYN to the victim; 298 once, on the generator's first SYN to port 8080; 299 once in each of the 8 seconds in which the generator opens 6–7 connections against a learned busiest second of 2 (limit `max(2 × 2, 4) = 4`). The attacker's own ICMP probe and gratuitous ARP name its real binding, so they never alert. Rule 297 does not alert on `new-port.pcap` (the generator–victim pair is known), and rule 298 does not alert on `new-peer.pcap` (port 80 is known): the matrix in `test-results.txt` shows each lab trace alerting only its own rule.

### Traces

- `arp-binding-baseline` (cyberlab #32 template): victim 192.0.2.10, peer .20, attacker .30; a direct UDP/5000 stream for 8 s, then forged ARP replies and a userspace relay (attack) or no poisoning (benign).
- `multi-client-baseline` (template): nginx 192.0.2.140, generator .141, clients .142/.143; 8 s of port-80 HTTP, then the generator adds port 8080 (`new-port`) or spikes its rate (`rate-spike`), with benign twins.
- `new-peer` (this bundle, `lab/mmt/cyberlab/new-peer/`): the template's new-port trace adds a port on a known pair, so it cannot exercise a new peer. The copy changes only `baseline_client.py` (two modes: in `new-peer` client-b stays silent for startup plus the 8 s window plus 1 s, then connects; `new-peer-benign` keeps it from the start), `mission.md`, `mechanism.md`, `expect.json` and the compose defaults. The local cyberlab checkout was not modified.

## Default benign set

Attached or excluded per rule class, decided before the first run (`references/lab-traffic.md` table; recorded in `run_tests.sh` step 2):

| Rule | Class | Excluded (row) |
|---|---|---|
| 295, 296 | T1557.002 ARP poisoning | none — all 7 attached |
| 297 | T1018, first contact between hosts (a host sweep is a scan) | `internet-scan` (scans) |
| 298 | T1046 network service discovery | `internet-scan` (scans, T1046), `tls-retry-reset` (port scans, T1046) |
| 299 | T1499.002, connection rate | `browser-cdn-burst` (connection rates) |

Every attached scenario gave 0 alerts in the gated run, and every excluded one 0 alerts in its informational run. **But the default window is 8 s and six of the seven scenario traces are shorter** (`browser-cdn-burst` 0.004 s, `rdp` 0.08 s, `dns` 0.8 s, `smb` 0.9 s, `internet-scan` 2.5 s, `tls-retry-reset` 6.0 s; only `win-keepalive`, 65 s, is longer). On those six the rules never leave learning, so the 0 is not false-positive evidence. Informational run (`run_tests.sh` step 4): learn on the first half of each scenario's packets (`LEARN_MODE=pkts`, `LEARN_PKTS` = half the frames), detect on the second half:

| Scenario (frames) | 295 | 296 | 297 | 298 | 299 |
|---|---|---|---|---|---|
| win-keepalive (73) | 0 | 0 | 0 | 0 | 0 |
| tls-retry-reset (36) | 0 | 0 | 0 | 0 | 0 |
| browser-cdn-burst (190) | 0 | 0 | 0 | 0 | 0 |
| dns (20) | 0 | 0 | 0 | 0 | 0 |
| rdp (30) | 0 | 0 | 1 | 0 | 0 |
| smb (42) | 0 | 0 | 1 | 0 | 0 |
| internet-scan (44) | 0 | 0 | 0 | 1 | 0 |

The binding and rate rules stay silent. Rule 297 alerts once on `rdp` and `smb` and rule 298 once on `internet-scan` (excluded for 298): each is a connection whose pair or port first appears in the second half of a trace that is shorter than a second. That is exactly what those rules flag; on a real network the window must be long enough to see the regular peers and services, and these alerts are the rule class's expected cost, not a defect to tune away.

## Existing-rule comparison

Searched: `examples/*/mmt-rules/` and the mmt-security-tii `rules/` for ARP, MAC binding, first-contact and per-host rate rules. The closest is the blind Kitsune rule 257 (`examples/2026-12-02-kitsune/mmt-rules/257.arp_mitm_poisoning.xml`: two conflicting ARP bindings within 15 s, no baseline). On the arp-binding-baseline pair it gives 6 alerts on `attack.pcap` and 0 on `benign.pcap` (`run_tests.sh` step 6). Rule 295 gives 11 (every forged reply, not only those paired within 15 s with a genuine one) and rule 296 adds the 74 relayed frames, which no ARP-only rule sees. No existing rule learns a baseline; rules 95 and 246 keep `em_` counters over fixed windows.

## Sensitivity (mutations, run on lg-remote copies, never committed)

| Test | Mutation | Result |
|---|---|---|
| 295 attack | `em_bind_find( ip, learning )` → `em_bind_find( ip, 0 )` (nothing learned) | attack 0 alerts, RESULT FAIL |
| 296 attack | same mutation | attack 0 alerts, RESULT FAIL |
| 297 benign | `return !learning && seen != 1;` → `return seen != 1;` (window gate removed) | benign twin 3 alerts, RESULT FAIL |
| 298 benign | event 1 `(tcp.flags == 2)` → `(tcp.flags != 0)` (SYN context dropped) | benign twin 37 alerts, RESULT FAIL |
| 299 benign | `MMT_SEC_HOSTRATE_K=0.5 MMT_SEC_HOSTRATE_MIN=0` | benign twin 18 alerts, RESULT FAIL |
| `check_doc_snippets.py` | one byte changed in a copied doc (`selftest.sh` case) | RESULT FAIL, exit 2 |

## Uncertainty

- Window semantics: `secs` starts at the first packet the rule evaluates (each rule's own filter), `pkts` counts `meta.packet_index` from the trace start. The 8 s default fits the labs; a deployment must set hours or days, and nothing here measured a long window.
- The baseline never adapts and the tables are not locked: state is shared by all threads of the process. The tests ran the single-threaded `mmt_sec_standalone`.
- Default benign set: informative only for `win-keepalive` under the default window (above).
- Alert volume: 296 alerts on every relayed frame (74 here); a busy MitM link gives one alert per frame.
- IPv4 only.
- Catalog: the site's catalog build (`landing-page/scripts/build-catalog.mjs`) needs an `ATTACK_OF` entry for each new run; it already fails on `main` for `2026-12-03-cic-ids2017`, and this run is not mapped either (out of scope here).

## Decision

Approve the reference doc, the skill changes and the five rules as tested templates. They are examples for the generator, not proposed for the mmt-security `rules/` directory.

## How the attack works and how the rule detects it

### Rules 295 and 296 — ARP cache poisoning (IP–MAC binding change)

**Attack.** The attacker sends ARP replies or requests that bind another host's IPv4 address to the attacker's MAC address. The victim updates its ARP cache and sends that host's traffic to the attacker, which relays it so the conversation continues (adversary in the middle). In the lab the attacker poisons the victim and the peer every 0.75 s after an 8 s direct baseline and relays the UDP stream in userspace.

**Signal.** Rule 295 reads ARP sender fields (`arp.ar_sip`, `arp.ar_sha`) of requests and replies; rule 296 reads `(ip.src, ethernet.src)` and `(ip.dst, ethernet.dst)` of IPv4 frames. Both learn which MACs each IP uses during the learning window, then flag a packet that binds a learned IP to a MAC never seen for it. It is distinctive because on a LAN an IP keeps its MAC until hardware changes, and the window records this network's real bindings; an IP first seen after the window has no baseline and never alerts.

**Rule logic.** One `THEN` with `delay_max="0"`: event 1 is an ARP request or reply (295) or an IPv4 frame between two addresses (296); event 2 calls `em_arp_binding` / `em_frame_binding`, which during the window stores up to 4 MACs per IP in a fixed 4096-slot table (inserts stop at 75 % load, overflow counted and logged in `on_unload`) and after it returns 1 for a never-learned binding. Window: `MMT_SEC_ARPBIND_*` / `MMT_SEC_IPMAC_*` `LEARN_MODE`, `LEARN_SECS` (8), `LEARN_PKTS` (10000).

**Look-alikes.** A replaced network card, a VM migrated to another host, a router or firewall failover (an IP answered by a standby MAC), DHCP handing a learned IP to a new device. The rule cannot tell these apart from poisoning; up to 4 learned MACs per IP absorb hosts seen with several interfaces during the window. Broadcast and multicast MACs and 0.0.0.0 senders (RFC 5227 probes) are skipped.

**Evasions.** Poisoning before or during the learning window makes the forged binding part of the baseline. Poisoning an IP that was silent during the window is not flagged (no baseline). Rule 295 alone misses poisoning whose ARP messages are not captured on the sensor's segment; rule 296 still sees the relayed frames. MAC spoofing that clones the real owner's MAC is invisible to both.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1557/002/ — how ARP cache poisoning works (forged replies, gratuitous ARP, relay)
- Detection: https://attack.mitre.org/techniques/T1557/002/ — detection analytics AN1092/AN1093: inconsistent IP-to-MAC mappings in packet capture
- Attack: https://www.rfc-editor.org/rfc/rfc826 — the ARP sender hardware and protocol address fields the rules read
- Detection: https://arxiv.org/abs/1802.09089 — Kitsune (NDSS 2018) learns the network from its first benign packets, the approach these rules follow

**References.**
- ATT&CK: T1557.002 https://attack.mitre.org/techniques/T1557/002/ — Adversary-in-the-Middle: ARP Cache Poisoning
- CAPEC: CAPEC-94 https://capec.mitre.org/data/definitions/94.html — Adversary in the Middle (AiTM)
- CVE: none found — searched: the ATT&CK T1557.002 page, the cyberlab lab references; ARP poisoning abuses the protocol and exploits no vulnerability

### Rule 297 — first contact between two hosts (new peer)

**Attack.** A host opens a TCP connection to a host it never talked to while the baseline was learned: lateral movement after a compromise, a host sweep before it, or an infected device reaching a new target. In the lab, client-b stays silent through the learning window and then connects to the web server.

**Signal.** TCP SYNs (flags exactly SYN) keyed by `(ip.src, ip.dst)`. The pairs seen in SYNs during the learning window are the baseline; after it, the first SYN of a pair never seen alerts once and the pair is stored. It is distinctive because a stable network reuses a small set of client-server pairs, which the window records; only SYNs count, so replies and established flows never look new.

**Rule logic.** `THEN`, `delay_max="0"`: event 1 `(tcp.flags == 2)`, event 2 `#em_new_peer( meta.utime, meta.packet_index, ip.src, ip.dst )`. A fixed 4096-slot table of 8-byte keys, inserts stop at 75 % load; a pair that cannot be stored alerts on every SYN (fail loud). Window: `MMT_SEC_NEWPEER_LEARN_MODE`, `LEARN_SECS` (8), `LEARN_PKTS` (10000).

**Look-alikes.** A new legitimate client, an update reaching a new server, a job that did not run during the window, the first contact in a short trace (the informational benign-noise run: one alert each on `rdp` and `smb`). The rule cannot tell these apart; a longer window makes them rarer.

**Evasions.** Contacts made during the learning window become baseline. Reusing a known pair (pivoting through a host that already talks to the target) is not new. UDP-only and ICMP traffic is out of scope of this rule (no SYN).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1018/ — remote system discovery: listing other systems before lateral movement
- Detection: https://arxiv.org/abs/1802.09089 — Kitsune (NDSS 2018) learns the hosts' normal channels and flags deviations from them

**References.**
- ATT&CK: T1018 https://attack.mitre.org/techniques/T1018/ — Remote System Discovery
- CVE: none found — searched: the ATT&CK T1018 page; a first contact exploits no vulnerability

### Rule 298 — first use of a service port on a host (new port)

**Attack.** A TCP port on a host is used for the first time after the baseline was learned: a probe of a service that is not normally used, a backdoor listener, or a service an attacker started. In the lab the generator starts requesting port 8080 on the web server after an 8 s port-80 baseline.

**Signal.** TCP SYNs (flags exactly SYN) keyed by `(ip.dst, tcp.dest_port)`. The services seen in SYNs during the window are the baseline; after it, the first SYN to an unseen host-port pair alerts once. It is distinctive because a stable network uses a fixed set of services. Only SYNs count: keyed on every segment, each reply to an ephemeral client port would look new (37 false alerts on the benign twin with the SYN context dropped).

**Rule logic.** `THEN`, `delay_max="0"`: event 1 `(tcp.flags == 2)`, event 2 `#em_new_port( meta.utime, meta.packet_index, ip.dst, tcp.dest_port )`; 6-byte keys in the same fixed table as rule 297. Window: `MMT_SEC_NEWPORT_LEARN_MODE`, `LEARN_SECS` (8), `LEARN_PKTS` (10000).

**Look-alikes.** A newly deployed service, a client using an alternate port (8080, 8443) for the first time, passive FTP or other dynamic-port protocols, an internet scan of the network (`internet-scan` is excluded for this class; it gave one alert in the informational half-window run).

**Evasions.** Using a port already used during the window (a backdoor on 443 of a host that serves 443), UDP services, or starting the service before the window.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1046/ — network service discovery: connections to services across hosts
- Detection: https://attack.mitre.org/techniques/T1046/ — analytic AN1058: rapid connections to multiple services or hosts in netflow/pcap telemetry
- Detection: https://arxiv.org/abs/1802.09089 — Kitsune (NDSS 2018) learns the normal channels from benign traffic

**References.**
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CVE: none found — searched: the ATT&CK T1046 page; a new service port exploits no vulnerability

### Rule 299 — connection rate above the host's own baseline

**Attack.** One host suddenly opens connections far faster than it did while the baseline was learned: a single-source HTTP or connection flood, a scripted brute force, or a bot that starts working. In the lab the generator goes from one request every 0.6 s to one every 0.15 s after the window while two other clients keep their pace.

**Signal.** TCP SYNs (flags exactly SYN) counted per source IP in 1 s buckets. The window records each host's busiest bucket; after it, a host whose bucket count passes `max(K × busiest, MIN)` (K 2, MIN 4) alerts once in that bucket. It is distinctive because the limit is each host's own learned rate rather than one threshold for every host, so a busy server and a quiet sensor are judged against themselves.

**Rule logic.** `THEN`, `delay_max="0"`: event 1 `(tcp.flags == 2)`, event 2 `#em_host_rate( meta.utime, meta.packet_index, ip.src )`. A fixed 4096-slot table of per-host counters (busiest learned bucket, current bucket and count); hosts first seen after the window have no baseline and are skipped. Settings: `MMT_SEC_HOSTRATE_K`, `MMT_SEC_HOSTRATE_MIN`, `MMT_SEC_HOSTRATE_BUCKET_SECS` and the window variables.

**Look-alikes.** A browser opening parallel connections (`browser-cdn-burst`, excluded for this class), a backup or update job that did not run during the window, a user's burst of activity. MIN keeps hosts that learned one connection per second from alerting on three.

**Evasions.** Ramping up during the learning window raises the baseline; staying under K × the learned rate; spreading the load over many sources (each new source has no baseline); flooding with packets other than SYNs.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1499/002/ — service exhaustion flood: high volumes of HTTP requests to one service
- Detection: https://attack.mitre.org/techniques/T1499/002/ — analytic AN0489: high-frequency, repetitive service requests from a single or small set of sources
- Detection: https://arxiv.org/abs/1802.09089 — Kitsune (NDSS 2018) learns per-host traffic statistics from benign traffic

**References.**
- ATT&CK: T1499.002 https://attack.mitre.org/techniques/T1499/002/ — Endpoint Denial of Service: Service Exhaustion Flood
- CVE: none found — searched: the ATT&CK T1499.002 page; a rate spike exploits no vulnerability
