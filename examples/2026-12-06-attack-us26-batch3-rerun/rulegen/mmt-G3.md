# mmt-G3: US26 batch 3 re-run, group G3 (C2, encrypted channels, cloud services), MMT-Security

**Result: PARTIAL** (11 properties in 10 rule files in `examples/2026-12-06-attack-us26-batch3-rerun/mmt-rules/630..639`; file 630 holds properties 630 and 640; every gate `RESULT PASS`). The status is PARTIAL, not COMPLETE, for these reasons:
- two rules are presence-only and one is a heuristic;
- 631's /file/upload branch is UNTESTED;
- 637 covers only the cleartext variant of a capture the metadata labels TLS;
- three captures have no rule (T1573.002, T1585.001, and the RDP part of T1104);
- the skill's regression and `check/` steps (Steps 0, 7 and 9) were not run under the no-git rule.

- Writer: mmt-G3, blind, unattended. Skill: `skills/mmt-rule-generator` v1.18.0 (re-run checkout).
- Engine: MMT-Security 1.2.20 with MMT-DPI 1.10.3 (6a0afb46) and the example plugins. Image: `us26-improve/mmt-plugins:dev`, run through the shim (`mmt-test-rule` = `test_rule.sh`, `dpi-lookup`) on the DGX (arm64). Nothing MMT ran on the Mac.
- DGX work dir: `~/experiments/attack-us26-b3r/rulegen/mmt-G3/`. It holds `research.md` (the benign-scenario decisions, written before the first test run), `run.sh`, `extra.sh` and `logs/<id>.{gate,extra,profiles}.log`.
- Every container was labelled `attack-us26-b3r-mmt-g3=1`, with a cap of 3. None were left running at the end (`docker ps -a --filter label=attack-us26-b3r-mmt-g3=1` lists 0).

## Fairness statement
- **Given:** the 10 G3 metadata lines (technique ids, tactic, attack, protocol and tool columns).
- **Looked at:**
  - the re-run skill's SKILL.md and its references (attack-signal, lab-traffic, rule-syntax, final-report);
  - `lab/shared/G3/README.md`, `G3-MANIFEST.tsv`, the env/shim scripts, and the payloads of the G3 lab traces (tshark in `cyberlab/tools:local`);
  - DPI attribute lists, and upstream source and docs fetched in this run (listed per rule).
- **Not touched:**
  - `~/datasets/`, and any US26 or CSE-CIC-IDS2018 pcap or CSV;
  - the paper's results and GitHub issues;
  - the forbidden batch-3 folders in every checkout (`rules`, `mmt-rules`, `rules-suricata`, `rulegen`, `evidence`, `report.md` of 2026-12-06-attack-us26-batch3; 2026-12-06-engine-limits-us26; the plugin generator's `docs/use-cases/us26-batch3/`);
  - other writers' work dirs or rule files.
- One near miss: `ls ~/experiments/attack-us26-b3r/rulegen` showed the names of other writers' folders (snort-G1, suricata-G1, suricata-G3). None was opened.

## Lab method and provenance
- **Attack traces:** the batch-3 G3 lab traces, unchanged. They are reimplementations: real HTTP from nginx and real TLS 1.2 from Python ssl, carrying each tool's documented wire bytes from source pinned at a commit. Profiled copies (checksum-bad, pcapng) come from `~/experiments/attack-us26-b3/labs/G3/<lab>/out/`.
- **One extra trace was generated, crafted:** `lab/mmt/G3/sandcat-beacon-onesegment.pcap` (sha256 bb355e31334c, 7 frames, 879 bytes; generator `gen_630_onesegment.py`; SHA256SUMS). It is a Sandcat-style POST /beacon whose headers and base64-JSON body share one TCP segment, which is how Go net/http sends a small body. It tests property 640 (a single-packet signature, so a crafted trace suffices; no timing is involved). Payload is inert.
- **Default benign set (12):**
  - 8 `benign-noise` scenarios (lab capture, `~/experiments/attack-us26-b2/refresh/traces/benign-noise/`): browser-cdn-burst 78de9bf19e02 (190 frames), dns 1d113e5ef945 (20), internet-scan 9d7d5bc3b8e4 (45), rdp c78cfbf63541 (30), smb c92490b5f4f9 (42), tls-retry-reset b1d3d022d854 (36), tls-retry-reset-nat 9ca2a98ae898 (180), win-keepalive 147da406c508 (74);
  - 4 look-alikes (lab capture, `~/experiments/attack-us26-b3r/traces/benign-lookalikes/`): dns-cdn 2c8715dff03d (24), rdp-tls a049bfbd09f0 (70), tls-nosni 1be8ccb3501b (45), http-exe-download 6ca344f31951 (30).
- **Attachment:** all 12 gate every rule except 637, which is `policy; class file-download-policy`. For 637, http-exe-download ran informationally, as a base rate. No benign-noise row excludes any of these rule classes.
- **Gating negatives:**
  - the 4 G3 lab benign traces: g3-http-c2/benign b97e8df7c722, g3-tls-c2/benign d64cfe72abf4, g3-faketls/benign efeaf008a0be, g3-xmrig-stratum/benign 9f514af0dd08;
  - the 9 other G3 attack traces, as cross-negatives for each rule.
- **Informational extra negatives (41 traces):**
  - batch 2: all 9 forced-auth traces; all 7 samba-ad traces (benign, dcsync, dcsync-nopriv, psexec, qwinsta, share-removal, trust-discovery); loic benign, http, tcp and udp;
  - batch 3, other groups: caldera-http, http-delivery, smtp-delivery, samba-ad, and the g4 ncexfil, ftp, ssh, dns, scan, snmp and tftp traces.
- **HOME_NET:** no rule splits home from external hosts, so it is not used.

## Per-technique results
The attack column is alerts on the capture's own lab trace. The benign column covers the 12 default scenarios, the 4 lab benign traces and the 9 G3 cross-negatives. Every gate is `RESULT PASS` in `logs/<id>.gate.log`.

| Capture | Rule(s) | Strength | Attack alerts | Benign alerts (12 default / 4 lab / 9 cross) | Extra negatives (41) | Profiles |
|---|---|---|---|---|---|---|
| T1041 Exfiltration over C2 (HTTP, Caldera) | 630 + 640 | signature | 630: 2 on caldera.pcap (2 of 3 /beacon POSTs; the second, f26/f28, carries raw base64, not base64 JSON, in the lab); 640: 1 on the crafted one-segment beacon | 0 / 0 / 0 | 5 on caldera-http/caldera-beacon.pcap (another group's Caldera trace: true positive), 0 elsewhere | PASS (8), NOTE checksum |
| T1041 (same capture) | 631 | signature | 1 (POST /file/download with paw) | 0 / 0 / 0 | 0 | PASS |
| T1104 Multi-Stage Channels (RDP, Covenant) | 632 | signature | 4 (covenant.pcap: 3 cookie requests + POST body) | 0 / 0 / 0 | 0 | PASS |
| T1665 Hide Infrastructure (HTTP, Metasploit) | 633 | heuristic | 3 (msf-http.pcap, /aaa9 x3) | 0 / 0 / 0 | 0 | PASS |
| T1573.002 Encrypted Channel (SSL) | no rule | - | - | - | - | - |
| T1001.003 Data Obfuscation (TLS, FakeTLS) | 634 | signature | 1 (faketls/attack.pcap ClientHello) | 0 / 0 / 0 | 0 | PASS |
| T1496 Resource Hijacking (XMRig) | 635 | signature | 1 (login) | 0 / 0 / 0 | 0 | PASS |
| T1496 (same capture) | 636 | policy | 2 (2 submits) | 0 / 0 / 0 | 0 | PASS |
| T1218.010 Regsvr32 (TLS) | 637 (cleartext variant only) | policy; class file-download-policy | 2 (regsvr32.pcap, 2 .sct responses) | 0 on 11 attached / 0 / 0; http-exe-download informational: 0 | 0 | PASS |
| T1537 Transfer to Cloud Account (TCP, OneDrive) | 638 | presence-only | 3 (cloud-onedrive.pcap) | 0 / 0 / 0 (cloud-gdrive 0) | 0 | PASS |
| T1567.002 Exfiltration to Cloud Storage (TCP, Google Drive) | 639 | presence-only | 3 (cloud-gdrive.pcap) | 0 / 0 / 0 (cloud-onedrive 0) | 0 | PASS |
| T1585.001 Establish Accounts (TCP, social sites) | no rule | - | - | - | - | - |

Commands:
- gate: `run.sh <id>` (for 630: `--id 630,640 --attack 630=caldera.pcap --attack 640=sandcat-beacon-onesegment.pcap`), which runs `mmt-test-rule --rule <id>.<name>.xml --id <id> --attack <own trace> --benign` × 25;
- extra negatives: `extra.sh <id>`;
- profiles: `mmt-test-rule ... --attack labs/G3/<lab>/out/<mode>.pcap --benign labs/G3/<lab>/out/benign.pcap --profiles rule-test`. Every rule printed 8 PASS profile lines plus the NOTE that MMT has no checksum switch; no verdict changed.

## Checks
| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| DPI declared | `dpi-lookup check tcp.p_payload tcp.payload_len http.method http.uri http.cookie ssl.server_name tcp.src_port ip.src ip.dst` | all found | PASS |
| DPI extracted | `probe_attrs.sh` on caldera, covenant, msf-http, regsvr32, cloud-onedrive, cloud-gdrive, faketls attack | http.method/uri on HTTP traces, ssl.server_name on TLS traces, tcp.payload_len everywhere; http.data count 0 (so bodies are read from tcp.p_payload) | PASS |
| Compile (-Werror) + lint | `test_rule.sh` through the shim | built, no warning, for all 10 | PASS |
| Runtime | `test_rule.sh` | exit 0 on every pcap | PASS |
| Detection | own lab trace per rule | table above | PASS (631 /file/upload UNTESTED) |
| False positives | 12 default + 4 lab benign + 9 cross-negatives | 0 for every rule | PASS |
| Regression / `check/` registration | not run: no git and no mmt-security test bed under the no-git rule | - | UNTESTED |
| Existing-rule search | not run against an mmt-security `rules/` tree (the shim image only); the earlier batch-3 rules are forbidden | - | - |
| Profiles | `--profiles rule-test` on the lab `out/` traces | 8 PASS per rule, checksum NOTE | PASS |
| Attack-signal check | `check_attack_signal.py --report rulegen/mmt-G3.md --rule mmt-rules/63{0..9}.*.xml --require-strength` | 190 PASS, 0 WARN | RESULT PASS |
| External traces | 41 extra negatives | 630: 5 on another group's Caldera beacon trace (true positive; 640: 0, the trace splits headers and body); no other alert | NOTE |

## Rules by strength
| Rule | Strength | Class | Look-alike scenarios | Look-alike estimate |
|---|---|---|---|---|
| 630 | signature | — | dns-cdn 0, rdp-tls 0, tls-nosni 0, http-exe-download 0 (--benign) | — |
| 640 (in file 630) | signature | — | dns-cdn 0, rdp-tls 0, tls-nosni 0, http-exe-download 0 (--benign) | — |
| 631 | signature | — | dns-cdn 0, rdp-tls 0, tls-nosni 0, http-exe-download 0 (--benign) | — |
| 632 | signature | — | dns-cdn 0, rdp-tls 0, tls-nosni 0, http-exe-download 0 (--benign) | — |
| 634 | signature | — | dns-cdn 0, rdp-tls 0, tls-nosni 0, http-exe-download 0 (--benign) | — |
| 635 | signature | — | dns-cdn 0, rdp-tls 0, tls-nosni 0, http-exe-download 0 (--benign) | — |
| 633 | heuristic | — | dns-cdn 0, rdp-tls 0, tls-nosni 0, http-exe-download 0 (--benign) | A benign HTTP request matches when its URI is a single base64url segment that is not all lowercase and whose byte sum mod 256 is one of 6 values. Random-token URIs (short links, cache-busting ids, API object ids such as /AbC12x) hit about 6 in 256 (2.3%). Plain word paths, file names with a dot, and multi-segment paths never match. Expect a handful of alerts a day per thousand users on networks with token-URL services; 0 in every benign trace here. |
| 638 | presence-only | — | dns-cdn 0, rdp-tls 0, tls-nosni 0, http-exe-download 0 (--benign) | Every OneDrive client: Windows hosts with OneDrive sync contact onedrive.live.com and storage.live.com many times a day, so it fires for nearly every Windows workstation daily. This is presence of the service, not exfiltration. |
| 639 | presence-only | — | dns-cdn 0, rdp-tls 0, tls-nosni 0, http-exe-download 0 (--benign) | Every Google API client (Chrome components, Android, Google Drive for desktop, many SaaS integrations) opens TLS to www.googleapis.com, so thousands of flows a day on a typical enterprise network. This is presence of Google APIs, not a Drive upload. |
| 636 | policy | — | dns-cdn 0, rdp-tls 0, tls-nosni 0, http-exe-download 0 (--benign) | — |
| 637 | policy | file-download-policy | http-exe-download 0 (informational run, base rate); dns-cdn 0, rdp-tls 0, tls-nosni 0 (--benign) | — |

## How the attack works and how the rule detects it

### Rules 630 and 640 — Caldera Sandcat HTTP beacon (T1041)

**Attack.** A Caldera Sandcat agent talks to its C2 over HTTP. Each beacon is a POST to the fixed path /beacon whose body is the base64 of a JSON profile, and the results beacon (SendExecutionResults) adds a "results" array to the profile before marshalling it, so collected data leaves inside the beacon. This is exfiltration over the existing C2 channel.

**Signal.** HTTP from agent to C2: method POST, URI exactly /beacon, then within 2 s a body on the same connection (same source IP and port, same server) that starts with eyJ, the base64 of the opening {" of a JSON object. It is distinctive because /beacon is the Sandcat constant and a base64-wrapped JSON body is not how analytics beacon endpoints post.

**Rule logic.** Two properties in one file.
- 630 is a THEN property over a 0–2 s window. Event 1 is `http.method == 'POST'` and `http.uri == '/beacon'`. Event 2 is `em_b64json_body(tcp.p_payload)` (a segment starting with eyJ), bound to event 1 by ip.src, ip.dst and tcp.src_port. It covers headers and body in separate segments, as in both lab Caldera traces.
- 640 is a delay-0 single-packet property: POST /beacon with `\r\n\r\neyJ` in the same segment. The engine did not match 630's event 2 on event 1's own packet (0 alerts on the crafted trace), so 640 covers that case. Go net/http sends a small body with its headers.

Results: 630 raised 2 alerts on the 3 lab beacons, and 640 raised 1 on the crafted one-segment beacon. The second lab beacon (f26/f28) carries raw base64 rather than base64 JSON, a fidelity gap in the lab: real Sandcat always marshals JSON before base64 (api.go L36, L124, L203).

**Look-alikes.** Web analytics and RUM endpoints are sometimes named /beacon, but they post JSON or form data in clear, not base64 JSON. There were 0 alerts on all 12 default scenarios, the lab benign browsing and the 28 extra negatives. It fired 5 times on another group's Caldera trace (caldera-http/caldera-beacon.pcap), as expected.

**Evasions.** The rule misses all of these:
- HTTPS contact;
- another contact (TCP, UDP, DNS, gRPC);
- an operator-changed beacon path;
- a body split across more than one segment after a delayed first byte beyond 2 s.

**Sources.**
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/contact/api.go — Sandcat HTTP contact: API_BEACON "/beacon" (L20), json.Marshal(profile) (L36), results beacon json.Marshal(profileCopy) (L124), base64 POST body (L203)
- Detection: https://attack.mitre.org/techniques/T1041/ — detection strategy DET0348, analysis of outbound C2 traffic content and volume

**References.**
- ATT&CK: T1041 https://attack.mitre.org/techniques/T1041/ — Exfiltration Over C2 Channel
- CVE: none found — searched: ATT&CK T1041 page, Sandcat source; a C2 channel exploits no vulnerability

### Rule 631 — Caldera Sandcat file transfer (T1041)

**Attack.** Sandcat fetches payloads with POST /file/download, carrying headers file, platform and paw (the agent id). It uploads collected files with POST /file/upload, a multipart body with X-Paw and X-Request-Id headers. The upload is the exfiltration step of T1041.

**Signal.** HTTP from agent to C2: method POST, URI /file/download or /file/upload, and in the same segment a header line paw: or X-Paw: (matched case-insensitively, because Go canonicalises header names and the lab sends lowercase). It is distinctive because "paw" is Caldera's agent identifier and appears nowhere else.

**Rule logic.** A delay-0 THEN property. Event 1 is method POST with one of the two URIs. Event 2 is `em_paw_header(tcp.p_payload)`, a case-insensitive bounded scan for \npaw: or \nx-paw:. It raised 1 alert (the /file/download request). /file/upload is not in the lab trace: UNTESTED.

**Look-alikes.** Generic upload endpoints named /file/upload exist, but they do not send a paw header. There were 0 alerts on all gating and extra traces.

**Evasions.** The rule misses HTTPS, other contacts, a renamed header in a modified agent, and headers split into a second segment.

**Sources.**
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/contact/api.go — /file/download (L53) with paw header (L61); /file/upload (L137) with X-Paw (L151)
- Detection: https://attack.mitre.org/techniques/T1041/ — DET0348, analysis of outbound C2 traffic content

**References.**
- ATT&CK: T1041 https://attack.mitre.org/techniques/T1041/ — Exfiltration Over C2 Channel
- CVE: none found — searched: ATT&CK T1041 page, Sandcat source

### Rule 632 — Covenant default HTTP profile (T1104)

**Attack.** A Covenant Grunt is a multi-stage C2 implant. It polls its listener with GET requests to /en-us/*.html and posts task output with POST requests, all shaped by DefaultHttpProfile: a fixed Cookie "ASPSESSIONID={GUID}; SESSIONID=1552332971750" and a fixed form body "i=a19ea23062db990386a3a478cb89d52e&data={DATA}&session=...".

**Signal.** TCP payload from implant to listener, on any port: the literal SESSIONID=1552332971750 (cookie) or i=a19ea23062db990386a3a478cb89d52e&data= (POST body). It is distinctive because both are fixed default-profile constants. The URLs (/en-us/index.html) are not used, because they look like ordinary sites.

**Rule logic.** A delay-0 THEN property. Event 1 is `em_covenant(tcp.p_payload)`, a bounded memcmp scan for either constant. Event 2 is `ip.src != ip.dst` for the addresses. It reads the payload rather than http.cookie so that a listener on a non-HTTP port is still covered and the POST body, which DPI does not expose as http.data here, can be matched. It raised 4 alerts: 3 cookie requests and the POST body.

**Look-alikes.** None known. The constants are random-looking numbers taken from the profile. There were 0 alerts on all gating and extra traces.

**Evasions.** The rule misses an operator-edited profile (Covenant profiles are meant to be edited), the HTTPS listener (Covenant supports TLS listeners), and the SMB bridge. It does not cover the RDP element of the capture (no rule; see below).

**Sources.**
- Attack: https://raw.githubusercontent.com/cobbr/Covenant/15b1fad37f29affb75c4652566d0123c20d5afd9/Covenant/Data/Profiles/DefaultHttpProfile.yaml — default URLs (L19-21), Cookie (L26), POST body (L28)
- Detection: https://attack.mitre.org/techniques/T1104/ — detection notes: analyse network data for uncommon flows and known C2 patterns

**References.**
- ATT&CK: T1104 https://attack.mitre.org/techniques/T1104/ — Multi-Stage Channels
- CVE: none found — searched: ATT&CK T1104 page, Covenant source

### Rule 633 — Meterpreter HTTP URI checksum (T1665)

**Attack.** A Metasploit reverse_http stager or Meterpreter session reaches its handler, often through a proxy or redirector that hides the real C2 (T1665), by requesting a random base64url URI. The handler reads the requested mode from the URI's 8-bit checksum: INITW/INITN 92, INITP 80, INITJ 88, INITPH 84, INIT_CONN 95, CONN 98.

**Signal.** HTTP request URI from client to server. The URI must be:
- one path segment of base64url characters, 4–128 long, optionally with a trailing slash;
- free of dots and query strings;
- not all lowercase letters.

The rule then alerts when the byte sum modulo 256 is one of the six mode values. It is distinctive because random-token single-segment URIs are rare in browsing, and among them only 6 sums in 256 match. Per-request precision is not high, hence heuristic.

**Rule logic.** A delay-0 THEN property. Event 1 is `em_msf_uri(http.uri) == 1`, which checks the shape and computes checksum8 as the handler does over the stripped URI (uri_checksum.rb L63, L71). The lab URI /aaa9 is 4 characters, while URI_CHECKSUM_MIN_LEN is 5 (L30). The handler side computes the checksum at any length (L38-52, L71), and L118 notes that 4-character URIs can still reach most checksums. The rule therefore uses a floor of 4, which also keeps the lab stager URI. It raised 3 alerts.

**Look-alikes.** Short links, cache-busting tokens and REST object ids (/AbC12x) can collide (about 2.3% of such URIs). Plain words (/login, /search), files (/favicon.ico) and multi-segment paths never match. There were 0 alerts on every benign trace (browser-cdn-burst, lab browsing, http-delivery, loic http, caldera-http browse). The proxy hop itself (`Via:` header) was not used, because it is lab-only and common.

**Evasions.** The rule misses all of these:
- HTTPS (reverse_https, the usual choice);
- custom LURI prefixes that add a second path segment;
- a URI with a query string;
- the UUID URI split across segments;
- C2 fronted by a CDN with TLS.

**Sources.**
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/e5ae2aa5121bcc419b131c3ed38cdbe8a6de7764/lib/rex/payloads/meterpreter/uri_checksum.rb — checksum mode values (L12-18), base64url stripping (L63) and whole-URI checksum (L71)
- Detection: https://attack.mitre.org/techniques/T1665/ — detection notes on hidden C2 infrastructure and proxy hops

**References.**
- ATT&CK: T1665 https://attack.mitre.org/techniques/T1665/ — Hide Infrastructure
- CVE: none found — searched: ATT&CK T1665 page, Metasploit source

### Rule 634 — FakeTLS ClientHello key share (T1001.003)

**Attack.** FakeTLS impersonates a TLS 1.3 handshake so that an RC4-encrypted reverse shell looks like HTTPS. Its client builds the ClientHello in C: it calls srand(time(0)), fills the 32-byte x25519 key share with rand(), then calls srand(time(0)) again and fills client_random and session_id alternately from rand(). Within one second the key share therefore equals the client random and session id bytes interleaved.

**Signal.** A TLS ClientHello from client to server, on any port, where key_share x25519 key[2i] = client_random[i] and key[2i+1] = session_id[i] for i = 0..15. It is distinctive because a real TLS stack draws the key share independently of the random and session id: a chance match has probability 2^-256. The SNI comes from a 14-name list of popular sites and is useless as a signal.

**Rule logic.** A delay-0 THEN property. Event 1 is `em_faketls(tcp.p_payload, tcp.payload_len) == 1`. It parses the record (16 03 xx, handshake type 1, 32-byte session id), skips the cipher suites and compression methods, walks the extensions to key_share (0x0033) and the x25519 entry (0x001d, length 32), and compares the 32 bytes. Every step is bounded by the payload length. It raised 1 alert (frame 4). The ServerHello is random-filled (server.go) and carries no signal.

**Look-alikes.** Every real TLS 1.3 ClientHello has an x25519 key share, but none with this relation. There were 0 alerts on tls-nosni, rdp-tls, tls-retry-reset, browser-cdn-burst and the real TLS 1.2 and 1.3 benign traces.

**Evasions.** The rule misses all of these:
- a FakeTLS variant that seeds once or reads /dev/urandom;
- the three srand(time(0)) calls straddling a one-second boundary (rare);
- a ClientHello split across TCP segments (MMT sees each segment separately);
- the server-only side.

**Sources.**
- Attack: https://raw.githubusercontent.com/raykaryshyn/FakeTLS/a8895ce19251b648d2e215c9b960f34e03f7be2a/client.c — craft_cli_hel: srand(time(0)) and key-share rand fill (L61-64), interleaved random/session id fill (L77-81), record header (L103-107)
- Detection: https://attack.mitre.org/techniques/T1001/003/ — detection notes on protocol impersonation and fake TLS handshakes

**References.**
- ATT&CK: T1001.003 https://attack.mitre.org/techniques/T1001/003/ — Data Obfuscation: Protocol or Service Impersonation
- CVE: none found — searched: ATT&CK T1001.003 page, FakeTLS source

### Rules 635 and 636 — XMRig Stratum login and Stratum share submission (T1496)

**Attack.** A cryptojacking implant runs XMRig, which logs in to a mining pool over line-delimited JSON-RPC Stratum. The login request has method "login" and params login, pass and agent, where agent is "XMRig/" followed by the version, OS and architecture and "libuv/...". After the login, the miner submits shares with method "submit" and params id, job_id, nonce and result.

**Signal.**
- 635 (signature): TCP payload from miner to pool, on any port, with "agent" : "XMRig/ (JSON whitespace tolerated: rapidjson emits none, the lab emits spaces) and a "login" key. It is distinctive because it is the XMRig user agent in a Stratum login.
- 636 (policy): a JSON-RPC object with "method" : "submit" plus "job_id", "nonce" and "result". This is a CryptoNote Stratum share submission, so it is mining whenever it fires, whatever the agent string.

**Rule logic.** Both are delay-0 THEN properties with an `em_` bounded scan on tcp.p_payload (payloads over 64 KiB are skipped), plus an `ip.src != ip.dst` event. 635 raised 1 alert (login) and 636 raised 2 (two submits).

**Look-alikes.** The lab's same-port generic JSON-RPC (ping, status, get_info) raised 0 alerts. Other JSON-RPC protocols (Ethereum, LSP) use different method names or lack job_id and nonce. A legitimate mining farm would trigger 636 by design (policy).

**Evasions.** The rules miss:
- TLS to the pool (XMRig --tls);
- a custom --user-agent (635 only; 636 still fires);
- XMRig proxies and the Bitcoin-style mining.submit (not covered);
- a JSON object split across TCP segments.

**Sources.**
- Attack: https://raw.githubusercontent.com/xmrig/xmrig/05dd6dcc406799ba21914c2384f51cb2d59b45ce/src/base/net/stratum/Client.cpp — login params login/agent (L644-646) and method (L654); submit params job_id/nonce/result (L221-223) and method (L249)
- Attack: https://raw.githubusercontent.com/xmrig/xmrig/05dd6dcc406799ba21914c2384f51cb2d59b45ce/src/base/kernel/Platform_unix.cpp — user agent format "%s/%s (Linux ..." (L51); APP_NAME "XMRig" in https://raw.githubusercontent.com/xmrig/xmrig/05dd6dcc406799ba21914c2384f51cb2d59b45ce/src/version.h (L12)
- Detection: https://attack.mitre.org/techniques/T1496/ — DET0267: outbound connections to mining pools

**References.**
- ATT&CK: T1496 https://attack.mitre.org/techniques/T1496/ — Resource Hijacking
- CVE: none found — searched: ATT&CK T1496 page, XMRig source

### Rule 637 — COM scriptlet over cleartext HTTP (T1218.010)

**Attack.** In Squiblydoo, `regsvr32 /s /n /u /i:URL scrobj.dll` (URL = the remote scriptlet address) downloads a remote .sct COM scriptlet and executes its script through scrobj.dll. A signed system binary proxies the execution.

**Signal.** A TCP payload from server to client (a cleartext HTTP response or any cleartext TCP) containing the scriptlet elements <scriptlet and <registration, matched case-insensitively. It is a scriptlet file delivered in clear: real activity whenever it fires (policy, class file-download-policy). The capture metadata says TLS. Over TLS only the attacker-chosen SNI is visible, so this rule targets the cleartext variant the lab reproduces and **will not fire on the TLS capture**. That assumption is stated here as required.

**Rule logic.** A delay-0 THEN property. Event 1 is `em_scriptlet(tcp.p_payload)`, two bounded case-insensitive scans. It raised 2 alerts (two .sct responses). http-exe-download, the class look-alike, ran informationally with 0 alerts (base rate on that scenario).

**Look-alikes.** Legitimate Windows Script Components (.wsc or .sct) distributed over HTTP would match. They are rare today. There were 0 alerts on all gating and extra traces.

**Evasions.** The rule misses:
- HTTPS (the capture's variant);
- compressed (gzip) or chunked responses where the tags fall in different segments;
- tags split across segments;
- a scriptlet without a registration element.

**Sources.**
- Attack: https://raw.githubusercontent.com/LOLBAS-Project/LOLBAS/master/yml/OSBinaries/Regsvr32.yml — remote .sct execution with scrobj.dll (L7); fetched 2026-12-06
- Attack: https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1218.010/src/RegSvr32.sct — scriptlet format: scriptlet element (L2), registration element (L3); fetched 2026-12-06, last commit 24549e3866407c3080b95b6afebf78e8acd23352
- Detection: https://attack.mitre.org/techniques/T1218/010/ — detection notes: network connections made by regsvr32.exe

**References.**
- ATT&CK: T1218.010 https://attack.mitre.org/techniques/T1218/010/ — System Binary Proxy Execution: Regsvr32
- CVE: none found — searched: ATT&CK T1218.010 page, LOLBAS Regsvr32 entry

### Rule 638 — OneDrive TLS server name (T1537)

**Attack.** An adversary moves collected data to a OneDrive account they control, through sync, sharing or the API, over HTTPS to the OneDrive service hosts.

**Signal.** A TLS handshake from client to server whose `ssl.server_name` is onedrive.com, onedrive.live.com, storage.live.com, files.1drv.com or a subdomain of one. MMT's ssl.server_name holds the SNI. On msf-tls, whose ClientHello has no SNI, it reported the certificate CN instead (observed, not probed by direction). The capture metadata says TCP; I assume that means HTTPS to the provider, where only the server name is visible. This is presence-only: it shows OneDrive is in use, not whose account receives the data.

**Rule logic.** A delay-0 THEN property. Event 1 is `em_onedrive(ssl.server_name)`, an exact or subdomain match, case-insensitive. It raised 3 alerts (3 handshakes). cloud-gdrive gave 0.

**Look-alikes.** Every benign OneDrive client matches: there is no tell between the attacker's account and the user's own. The default set has no OneDrive traffic (0).

**Evasions.** The rule misses Encrypted Client Hello, domain fronting through another Microsoft front end, Graph API (graph.microsoft.com) transfers, and SharePoint-hosted OneDrive for Business (*.sharepoint.com).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1537/ — transfer of data to another cloud account on the same service
- Detection: https://learn.microsoft.com/en-us/sharepoint/required-urls-and-ports — Microsoft's list of OneDrive hosts (onedrive.com, onedrive.live.com, *.onedrive.live.com, *.files.1drv.com, storage.live.com) that a monitor can watch

**References.**
- ATT&CK: T1537 https://attack.mitre.org/techniques/T1537/ — Transfer Data to Cloud Account
- CVE: none found — searched: ATT&CK T1537 page

### Rule 639 — Google Drive API host (T1567.002)

**Attack.** An adversary exfiltrates files to Google Drive through the Drive API upload endpoint https://www.googleapis.com/upload/drive/v3/files, over HTTPS.

**Signal.** A TLS handshake from client to server whose ssl.server_name is www.googleapis.com. The capture metadata says TCP; I assume that means HTTPS to the provider. The upload path is encrypted, so this is presence-only: it shows Google API use, not a Drive upload.

**Rule logic.** A delay-0 THEN property. Event 1 is `em_gapi(ssl.server_name)`, an exact case-insensitive comparison. It raised 3 alerts. cloud-onedrive gave 0.

**Look-alikes.** Every Google API client (browsers, Drive for desktop, Android, SaaS integrations) matches. There were 0 in the default set, which has no Google traffic.

**Evasions.** The rule misses ECH, the other Drive hosts (content.googleapis.com, drive.google.com via the web UI), rclone through another endpoint, and domain fronting.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1567/002/ — exfiltration to cloud storage services
- Detection: https://developers.google.com/workspace/drive/api/guides/manage-uploads — Drive upload endpoint www.googleapis.com/upload/drive/v3/files (fetched HTML line 5698)

**References.**
- ATT&CK: T1567.002 https://attack.mitre.org/techniques/T1567/002/ — Exfiltration Over Web Service: Exfiltration to Cloud Storage
- CVE: none found — searched: ATT&CK T1567.002 page

## Captures with no rule
- **T1573.002 Encrypted Channel (SSL, Metasploit/OpenSSL): no rule.** The application data is encrypted. The Meterpreter client uses the OS TLS stack, so it has no tool-constant ClientHello.
  - The handler certificate is generated with a random subject and a different random issuer (rex-socket `lib/rex/socket/ssl.rb`, master fetched 2026-12-06, L19-30). It holds no constant, and MMT-DPI exposes no certificate field (`dpi-lookup proto ssl`: server_name, version, ALPN, SNI-hidden and JA4 only).
  - The lab's CN WIN-7PACILN5L1G and its JA4 come from the lab's Python stack: lab-only.
  - A no-SNI or self-signed heuristic is a tls-heuristic that the tls-nosni and rdp-tls look-alikes exist to reject.
- **T1104, the RDP element: no rule.** An RDP session is ordinary RDP, and rdp and rdp-tls in the default set are exactly that traffic. Only the Covenant HTTP element has a rule (632).
- **T1585.001 Establish Accounts, Social Media (TCP): no rule.** Account sign-up on Facebook, GitHub or Microsoft is ordinary user web activity. Over TLS only the site's SNI is visible, and benign users carry the same SNI. ATT&CK (https://attack.mitre.org/techniques/T1585/001/) puts detection at monitoring social media for personas, not at the network. The lab's cleartext POST /signup to Host github.com is not how these sites are reached.
- **T1218.010, the TLS variant named by the capture metadata:** no TLS rule (SNI only, attacker-chosen). 637 covers only the cleartext variant.

## File integrity
The rule files on the Mac and their DGX copies have identical sha256 (630 7aac2665ccba, 631 3c0e2d73bdd3, 632 ca8445bb4be3, 633 ae70f097b840, 634 0f3e89873d9f, 635 226482e3e5a7, 636 ea549a7d97ab, 637 bb855462f858, 638 833be274d446, 639 2e75fcab3fe8). Rules 630 (with 640 added) and 633 (Constants line only) were re-gated after their last edit: both `RESULT PASS`.

## Deviations
1. **Docker label.** `SRG_DOCKER_LABEL=attack-us26-b3r-mmt-g3` is rejected by the shim, which needs key=value. I used `attack-us26-b3r-mmt-g3=1`. The first probe attempt also used `attack-us26-b3r=mmt-g3`; its containers exited with the run.
2. **Skipped steps (no git):** Repo Sync, the Step 0 regression baseline, Step 7 (`add_check.sh`/`regression.sh`) and Step 9 (PR). There is no mmt-security checkout test bed: MMT runs through the shim image only.
3. **No `--valgrind`:** the shim does not support it.
4. **No `cyberlab_deps.sh probe`** (it calls git). No new cyberlab traces were needed. Profiles were checked on the existing lab `out/` traces.
5. **Work dir:** the work dir is the DGX `rulegen/mmt-G3/` instead of `~/.cache/mmt-rule-generator/<ts>`. There is no separate brief.md or attack-signal.md: the seven parts are in this report, and research.md holds the benign decisions.
6. **CAPEC not looked up** (optional). The References lines omit CAPEC.
7. **Rule 633 length:** the URI floor is 4 characters. The generator's minimum is 5 (uri_checksum.rb L30), but the handler accepts any length (L38-52) and L118 notes that 4 can match. The lab stager URI /aaa9 is 4 characters.
8. **Lab fidelity gap for 630:** the lab's second Caldera beacon (f26/f28) has a raw base64 body, not base64 JSON. The rule follows the source (api.go L36, L124, L203) and misses it. Property 640 (one segment) was added after the crafted trace showed that 630's event 2 does not match on event 1's own packet. It lives in the same file as 630.
10. **Extra negatives widened:** the first informational run used 28 traces. The final run uses 41: every b2 forced-auth and samba-ad trace was added after review. No new alert.
9. **Unpinned sources:** the rex-socket ssl.rb, LOLBAS and atomic-red-team sources were fetched from master (2026-12-06), not pinned.
