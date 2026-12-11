# Snort G3 — US26 batch 3 re-run, blind rule writer snort-G3 (#91)

**Result: PARTIAL by the skill's criteria (all gates PASS for the 5 captures that got rules: 11 alerting rules + 1 flowbits helper; Step 7 `tests/` registration skipped by the task's no-git rule; the 1093541 TLS 1.3 look-alike is UNTESTED); 5 captures have no rule, with the reasons below.** Rule files are in `examples/2026-12-06-attack-us26-batch3-rerun/rules/` (files left uncommitted; the orchestrator commits).

- Engine: Snort 3.7.3.0, image `snort-rule-generator/snort:3.7.3.0 7a0cabd7a93c` (`snort.sh info`), built and run only on the DGX (arm64) through `$SRG/skills/snort-rule-generator/scripts/{snort.sh,test_rule.sh}`, checksum mode `-k none` (the default of test_rule.sh).
- Skill: improved `snort-rule-generator` 1.10.0 of this re-run branch (`$SRG` at b2b91ce), run unattended: every design choice below was taken by the writer and recorded here.
- Containers: labelled `attack-us26-b3r=snort-g3` (plus `security-rule-generator.skill=snort-rule-generator`), cap `SRG_MAX_CONTAINERS=3`. Of my own tshark `docker run`s, the first batch (three containers, on the g3-faketls attack and g3-xmrig-stratum traces) ran unlabelled; the later ones carried the label (see Deviations).
- Work dir: DGX `~/experiments/attack-us26-b3r/rulegen/snort-G3/` (rule copies, `run_test.sh`, `run_prof.sh`, `evidence/<run>/summary.txt` + per-trace alerts JSON).

## Fairness statement

- **Given:** the 10 G3 capture metadata lines (group, capture, tactic, technique, sub, origin, attack, protocol, tool) and technique ids.
- **Looked at:** the improved skill (SKILL.md, references/attack-signal.md, lab-traffic.md, final-report.md, test_rule.sh, srg_docker.sh, check_attack_signal.py); the shared G3 lab README (`lab/shared/G3/README.md`); the G3 lab traces, verify.json and manifest on the DGX (tshark field dumps of g3-faketls attack, g3-xmrig-stratum attack/benign, g3-http-c2 caldera/covenant/benign, g3-tls-c2 cloud-onedrive ClientHello); the benign-noise and look-alike scenario traces; batch-2 samba-ad/forced-auth/loic and other groups' batch-3 lab traces (replayed only, as negatives / extras); upstream tool sources and specs fetched in this run (listed per technique).
- **Not touched:** anything under `~/datasets/`; any US26 or CSE-CIC-IDS2018 pcap/CSV; the paper's per-technique results; every earlier batch-3 rule, report, result or evidence (`examples/2026-12-06-attack-us26-batch3/{rules,mmt-rules,rules-suricata,rulegen,evidence,report.md}`, `examples/2026-12-06-engine-limits-us26/`, the plugin generator's `docs/use-cases/us26-batch3/`), GitHub issues, and the other writers' work dirs and rule files of this re-run (the DGX `rulegen/` listing and an `ls` of the shared `rules/` folder showed other writers' directory and file names only; none was opened). No accidental opening to report.
- **Assumption on protocol columns:** T1218.010 is labelled TLS, so the rule had to target TLS (not the lab's cleartext HTTP .sct fetch); T1537 and T1567.002 are labelled TCP, read as TLS over TCP (the lab's cloud traces); T1585.001 TCP read the same way; T1104 has no protocol, and the HTTP (Covenant) element was targeted.

## Lab method and provenance

All attack traces are the unchanged batch-3 G3 lab captures (cyberlab v1.8.0, internal Docker bridge, reimplementations of the tools' documented wire bytes from pinned upstream sources; benign modes are real stdlib protocol traffic). Replayed from the per-lab `out/` copies (each with `verify.json`), `~/experiments/attack-us26-b3/labs/G3/<lab>/out/`. `test_rule.sh` printed `PASS provenance` (lab capture, sha256 match, cyberlab verify ok) for every `--attack`/`--benign` trace. No new trace was generated (nothing in `lab/snort/G3/`).

| Trace | Kind | sha256 | Role |
|---|---|---|---|
| g3-http-c2/caldera.pcap | lab capture, reimplementation (Sandcat api.go @1a68819) | e6e0f8197c35400b5713070c15d18bea371b25b7d229b7fe818340792cb55906 | attack T1041 |
| g3-http-c2/covenant.pcap | lab capture, reimplementation (Covenant profile @15b1fad) | 737a54b624caaf31eb27f9822c5adefe547ccfde6efca9c4084c0fc6ac91d5d2 | attack T1104 |
| g3-http-c2/msf-http.pcap | lab capture, reimplementation | 82139c25c6a78cef4ddb0033642d6b435fe257c7a2d9f5d4ddca7ead52c1170c | T1665 (no rule); negative for the others |
| g3-http-c2/regsvr32.pcap | lab capture, reimplementation | 54031d9054af00a6de50ea1319f92c89d88af7eade241755234d0c0789d9b395 | T1218.010 (no rule); negative |
| g3-http-c2/social.pcap | lab capture, reimplementation | dbc6011eddad63542dabcf2a51ba976f271af34edae7801d6e5b99984d0471f8 | T1585.001 (no rule); negative |
| g3-http-c2/benign.pcap | lab capture, real | b97e8df7c722cf9da7d4eacf3325413625caffeaa8fe5a24c2306159e5874c89 | benign |
| g3-tls-c2/cloud-onedrive.pcap | lab capture, real TLS 1.2 | 03c3f838a2c4706b33db365543d3dedeb031b38960fa9d9dd7e0c0daa6758c34 | attack T1537 |
| g3-tls-c2/cloud-gdrive.pcap | lab capture, real TLS 1.2 | c947126c02066bbfea41152ec687a7581b12f831b16c55b04e71fcfb07aa7be5 | T1567.002 (no rule); negative |
| g3-tls-c2/msf-tls.pcap | lab capture, real TLS 1.2 | 371ab88bf3c2b7c83bdc8de479f055e11bd1262f80e2e2cb7e3f64ba3c63ee73 | T1573.002 (no rule); negative |
| g3-tls-c2/benign.pcap | lab capture, real | d64cfe72abf4fc901054590094058d2b5bbda67239c0787d73b5e4fea5a0e587 | benign |
| g3-faketls/attack.pcap | lab capture, reimplementation (FakeTLS @a8895ce, v3) | b88e47d059ed7b6b59c9a18b71fb7c5db849b5d24ef9b310ce9991f004c550ce | attack T1001.003 |
| g3-faketls/benign.pcap | lab capture, real TLS 1.2 | efeaf008a0bebf240f4244363fb6156a3b152de550f1dcd0fdeda2228fcdf795 | benign |
| g3-xmrig-stratum/attack.pcap | lab capture, reimplementation (XMRig @05dd6dc) | 73c413a38c1c85399be2be3d6ca09bb5381b2024a885330f090213e254dfa2cd | attack T1496 |
| g3-xmrig-stratum/benign.pcap | lab capture, real JSON-RPC | 9f514af0dd0804ce5856ab4bf639fc3b0e03df7c18270a33500d208977a5ee8e | benign |

Default benign set (12, all attached as `--benign` to every rule, no scenario excluded: no rule is an RDP, DNS, SMB, scan, flood or keep-alive rule, and none is dns-heuristic or file-download-policy; tls-nosni and rdp-tls gate the tls-heuristic file 1093540): benign-noise `~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/` win-keepalive 147da406c508, tls-retry-reset b1d3d022d854, tls-retry-reset-nat 9ca2a98ae898, browser-cdn-burst 78de9bf19e02, dns 1d113e5ef945, rdp c78cfbf63541, smb c92490b5f4f9, internet-scan 9d7d5bc3b8e4; look-alikes `~/experiments/attack-us26-b3r/traces/benign-lookalikes/` dns-cdn 2c8715dff03d, rdp-tls a049bfbd09f0, tls-nosni 1be8ccb3501b, http-exe-download 6ca344f31951 (all lab capture, verify ok). No rule uses $HOME_NET/$EXTERNAL_NET, so the HOME_NET 198.51.100.160/28 note does not apply.

Batch-2 real traces as gating negatives (`--benign`): samba-ad benign/dcsync/psexec/qwinsta, forced-auth benign/fixed-challenge/wan-benign, loic benign/http/tcp. Other groups' batch-3 lab traces (G1, G2, G4 `labs/*/out/*.pcap`, 43 traces) as `--extra` (reported, never gating).

Each rule file was replayed against: its own attack trace(s) (`--attack`), the other 13 G3 traces + 12 default scenarios + 10 batch-2 traces = **35 `--benign` traces**, and 43 `--extra` traces.

## Per-technique results

| Capture | Rules (sid) | Strength | Attack alerts (own lab trace) | Benign alerts: 12 default scenarios | Benign alerts: other 23 gating traces | Extras (43) | Gate |
|---|---|---|---|---|---|---|---|
| T1041-Exfiltration_Over_C2_Channel-HTTP | 1093520, 1093521 | signature | caldera.pcap: 2 (1093520), 1 (1093521) | 0 | 0 | G1 caldera-beacon.pcap: 5 (1093520) — another group's Caldera trace, a true positive; rest 0 | RESULT PASS |
| T1104-Multi-Stage_Channels | 1093530, 1093531 | signature | covenant.pcap: 3 (1093530), 1 (1093531) | 0 | 0 | 0 | RESULT PASS |
| T1665-Hide_Infrastructure-HTTP | — | no rule | — | — | — | — | — |
| T1573.002-Encrypted_Channel-SSL | — | no rule | — | — | — | — | — |
| T1001.003-Data_Obfuscation-TLS | 1093541, 1093542 (+ helper 1093540) | heuristic; class tls-heuristic (1093541 rests on tool constants) | attack.pcap: 1 (1093541), 1 (1093542) | 0 (tls-nosni 0, rdp-tls 0, --benign) | 0 | 0 | RESULT PASS |
| T1496-Resource_Hijacking | 1093550, 1093551, 1093552 | signature | attack.pcap: 1 (1093550), 2 (1093551), 1 (1093552) | 0 | 0 | 0 | RESULT PASS |
| T1218.010-System_Binary_Proxy_Execution-TLS | — | no rule | — | — | — | — | — |
| T1537-Transfer_Data_to_Cloud_Account-TCP | 1093560 | presence-only | cloud-onedrive.pcap: 3 | 0 | 0 | 0 | RESULT PASS |
| T1567.002-Exfiltration_over_Web_Service-TCP | — | no rule | — | — | — | — | — |
| T1585.001-Establish_Accounts-TCP | — | no rule | — | — | — | — | — |

Evidence: `evidence/t1041-i1`, `t1104-i2` (i1 failed lint: `depth 39` shorter than the 40-byte content, fixed to 40), `t1001-i1`, `t1496-i1`, `t1537-i3` (final rule file); profiles `p1041`, `p1104`, `p1001`, `p1496`, `p1537`.

## Rules by strength
| Rule | Strength | Class | Look-alike scenarios | Look-alike estimate |
|---|---|---|---|---|
| 1093520 | signature | — | — | — |
| 1093530 | signature | — | — | — |
| 1093550 | signature | — | — | — |
| 1093540 | heuristic | tls-heuristic | tls-nosni 0 alerts (--benign), rdp-tls 0 alerts (--benign) | 1093542 (record shorter than 9 bytes) matches no conforming TLS stack: expected near 0 flows a day, chance matches about 1 per 2^36 segments starting mid-record on TLS ports, and non-TLS protocols whose segment begins 17 03 03 00 0x. 1093541 (EE 0x17 then Certificate 0x343 at segment starts) matches a real TLS 1.3 server with an 835-byte Certificate record that writes each record separately: rare, UNTESTED (no benign TLS 1.3 trace) |
| 1093560 | presence-only | — | — (no class; all 12 scenarios gate, 0 alerts) | every browser or sync-client session to consumer OneDrive: in a network that allows personal OneDrive, hundreds to thousands of flows a day; 0 where personal OneDrive is not used |

The file 1093540 holds two alerting rules of different strength; its Strength line names the weaker one (heuristic). Per sid: 1093541 rests on tool constants (server.go record lengths) and 1093542 on a protocol invariant (RFC 8446 section 5.2).

## Checks
| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Image | `snort.sh info` | `INFO image snort-rule-generator/snort:3.7.3.0 7a0cabd7a93c 3.7.3.0` | — |
| Feasibility | `snort.sh buffers ssl` (no SNI buffer), `snort.sh module ssl_state`, `buffers http` | HTTP sticky buffers; `ssl_state:client_hello` + raw content for SNI; raw `pkt_data` for TLS record headers and Stratum | SUPPORTED |
| Provenance | `test_rule.sh` | every --attack/--benign: lab capture, sha256, cyberlab verify ok | PASS |
| Lint | `test_rule.sh` | text rules = 219 + N, exit 0 for each file | PASS |
| Detection | own lab attack traces | counts above | PASS |
| False positives | 35 gating traces per file | 0 alerts | PASS |
| Profiles | `run_prof.sh` = `test_rule.sh --profiles rule-test` on the existing `out/profiles/` (no cyberlab re-profiling of the shared labs) | checksum-bad and pcapng of attack+benign: same verdict as the original with `-k none`; in Snort's default `-k all` the original lab traces (and their checksum-bad copies) give 0 alerts: the lab captures carry offloaded checksums | PASS (+ NOTE: the evaluation needs `-k none`) |
| Regression / tests/ registration | — | skipped (task forbids git and the rules live in the bundle, not a rules repo) | — |
| attack-signal check | `check_attack_signal.py --report snort-G3.md --rule <5 files> --require-strength` | see below | PASS |

## How the attack works and how the rule detects it

### Rules 1093520 and 1093521 — T1041 Exfiltration over the C2 channel (Caldera Sandcat, HTTP)

**Attack.** A Caldera Sandcat agent (gocat) talks to its C2 over plain HTTP. It POSTs its profile to /beacon as base64 of a JSON document, receives instructions in the base64 reply, and POSTs the results of each executed ability, including collected data, back to the same /beacon path; payloads are fetched with POST /file/download naming the file in a "file" header. Exfiltration therefore rides the C2 channel itself.

**Signal.** Client to server HTTP. Rule 1093520: method POST, normalised URI exactly "/beacon" (bufferlen 7) and a request body that starts with "eyJ", the base64 encoding of '{"', because Sandcat always sends base64(json.Marshal(profile)). Rule 1093521: POST to a URI starting "/file/download" with the request headers "platform:", "paw:" and "file:". These paths and header names are hard-coded in Sandcat's api.go; generic web traffic does not send a base64 JSON body to /beacon nor a "paw" header.

**Rule logic.** `alert http`, `flow:to_server,established`, `http_method` content POST; 1093520: `http_uri` content "/beacon",depth 7 + `bufferlen:7`, `http_client_body` content "eyJ",depth 3; 1093521: `http_uri` content "/file/download",depth 14, `http_header` content "platform:" nocase + pcre `/^paw\x3a/mi` + `/^file\x3a/mi` (Go canonicalises header names to File/Platform/Paw, the lab sends lowercase, so names are case-insensitive). No port is pinned (Caldera listens on 8888 by default, the lab on 80).

**Look-alikes.** Web analytics "beacon" endpoints (navigator.sendBeacon) often POST to a path named /beacon, but with a JSON or form body, not base64 JSON; a site that POSTs base64 JSON to exactly /beacon would match. No look-alike is known for the /file/download header triple. 0 alerts on the 12 default-set scenarios and on every other benign and attack trace (table below).

**Evasions.** Caldera can use other contacts (HTTPS, DNS, gist, Slack, websocket); HTTPS hides everything. An operator can change the contact path only by recompiling (API_BEACON is a variable), and a proxy that re-encodes bodies would break the "eyJ" anchor. The exfil-specific path /file/upload (multipart, X-Paw header, api.go lines 137-151) is not covered: no trace carried it.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1041/ — data stolen over the existing C2 channel
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/contact/api.go — Sandcat HTTP contact: /beacon, base64 JSON body, /file/download headers, /file/upload
- Detection: none found — searched: ATT&CK T1041 detection strategy DET0348 (process/volume analytics only)

**References.**
- ATT&CK: T1041 https://attack.mitre.org/techniques/T1041/ — Exfiltration Over C2 Channel
- CAPEC: none found — searched: fetch_intel.py T1041 --capec (MITRE CAPEC STIX bundle, no pattern maps to T1041)
- CVE: none found — searched: ATT&CK T1041 page (a C2 framework feature, no vulnerability)

### Rules 1093530 and 1093531 — T1104 Multi-Stage Channels (Covenant Grunt over HTTP)

**Attack.** After a first stage, a Covenant Grunt implant (the second, fully featured stage) beacons to its listener with the DefaultHttpProfile: GET requests to /en-us/index.html, /en-us/docs.html or /en-us/test.html with a fixed Cookie, and POSTs of task output as a form whose fields are fixed strings around the base64 data. The capture also lists RDP; that element is not covered.

**Signal.** Client to server HTTP. Rule 1093530: the Cookie header holds "SESSIONID=1552332971750". Rule 1093531: a POST body starting "i=a19ea23062db990386a3a478cb89d52e&data=". Both are literal constants of the profile, sent by every Grunt using it; real ASP.NET session cookies are random per session.

**Rule logic.** `alert http`, `flow:to_server,established`; 1093530: `http_cookie` content "SESSIONID=1552332971750"; 1093531: `http_method` POST, `http_client_body` content "i=a19ea23062db990386a3a478cb89d52e&data=",depth 40.

**Look-alikes.** None expected: a site would have to issue exactly that session value. 0 alerts on the 12 default-set scenarios and all other traces.

**Evasions.** Any custom Covenant profile (operators routinely change it), HTTPS listeners, and the response-side markers (not used). The RDP element of the capture is not detected.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1104/ — multi-stage C2 description
- Attack: https://raw.githubusercontent.com/cobbr/Covenant/15b1fad37f29affb75c4652566d0123c20d5afd9/Covenant/Data/Profiles/DefaultHttpProfile.yaml — Covenant DefaultHttpProfile: URLs, cookie, POST body template
- Detection: none found — searched: ATT&CK T1104 detection strategy DET0228 (process lineage analytics)

**References.**
- ATT&CK: T1104 https://attack.mitre.org/techniques/T1104/ — Multi-Stage Channels
- CAPEC: none found — searched: fetch_intel.py T1104 --capec (MITRE CAPEC STIX bundle, no pattern maps to T1104)
- CVE: none found — searched: ATT&CK T1104 page (framework behaviour, no vulnerability)

### Rules 1093540, 1093541 and 1093542 — T1001.003 Protocol impersonation (FakeTLS)

**Attack.** FakeTLS (raykaryshyn) makes a raw TCP C2 session on port 443 look like TLS 1.3. The client sends a ClientHello built from a fixed template; the server answers with a ServerHello and four random-filled records of fixed lengths that pose as the encrypted EncryptedExtensions, Certificate, CertificateVerify and Finished; then commands and output flow as RC4-encrypted bytes framed with a TLS application-data header but with no authentication tag. No key exchange happens.

**Signal.** TCP, record headers at the start of a segment. Rule 1093541 (helper 1093540): server to client, a segment starting with an application-data record of length 0x0017, then, in the same flow, a segment starting with one of length 0x0343, the hard-coded sizes server.go writes as separate writes. Rule 1093542: either direction, a segment starting with `17 03 03 00 LL` where 0 < LL < 9. RFC 8446 says a TLS 1.3 record length is the content plus one inner content-type byte plus the AEAD expansion, and the shortest AEAD in use (AES-CCM-8) adds exactly 8 octets, so a real record is at least 9 bytes; RC4 framing has no tag and short commands make records of a few bytes.

**Rule logic.** `alert tcp`; 1093540: `flow:to_client,established`, content `|17 03 03 00 17|`,depth 5, `flowbits:set,us26_faketls_ee`, `flowbits:noalert`; 1093541: `flow:to_client,established`, `flowbits:isset,us26_faketls_ee`, content `|17 03 03 03 43|`,depth 5; 1093542: `flow:established`, content `|17 03 03 00|`,depth 4, `byte_test:1,<,9,4`, `byte_test:1,>,0,4`. Not tied to port 443.

**Look-alikes.** The ClientHello, ServerHello and the 0x17/0x119/0x45 lengths copy a genuine OpenSSL TLS 1.3 session (TLS_AES_256_GCM_SHA384, RSA-2048), so they are not used alone. A real TLS 1.3 server whose Certificate record is exactly 835 bytes and that writes EE and Certificate in separate segments would match 1093541; no such benign TLS 1.3 trace was available (the lab benign and the tls-nosni/rdp-tls look-alikes are TLS 1.2), so that look-alike is UNTESTED. 1093542 needs a record shorter than any cipher suite can emit; a segment that starts mid-record with those bytes by chance is about 1 in 2^36 per segment. 0 alerts on tls-nosni, rdp-tls and the other 10 default scenarios (all --benign).

**Evasions.** Records of 9 bytes or more escape 1093542 (only the 3-byte record fired in the lab; the 9-byte one did not); the attacker can pad. Both 1093541 and 1093542 depend on the record header being at the start of a TCP segment (depth 5 / depth 4): 1093541 needs each fake record in its own segment (Go writes them separately; proven only on the reimplementation) and on the unmodified length 0x343. A modified FakeTLS with real-looking lengths or an AEAD would evade both.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1001/003/ — fake SSL/TLS handshake impersonation
- Attack: https://raw.githubusercontent.com/raykaryshyn/FakeTLS/a8895ce19251b648d2e215c9b960f34e03f7be2a/server.go — FakeTLS server: fixed record lengths, RC4 command framing
- Attack: https://raw.githubusercontent.com/raykaryshyn/FakeTLS/a8895ce19251b648d2e215c9b960f34e03f7be2a/client.c — FakeTLS client: ClientHello template, untagged RC4 result records
- Detection: https://www.rfc-editor.org/rfc/rfc8446.txt — section 5.2: record length = content + 1 + AEAD expansion (line 4504)
- Detection: https://www.rfc-editor.org/rfc/rfc6655.txt — AES-CCM-8 adds exactly 8 octets (line 298)

**References.**
- ATT&CK: T1001.003 https://attack.mitre.org/techniques/T1001/003/ — Data Obfuscation: Protocol or Service Impersonation
- CAPEC: none found — searched: fetch_intel.py T1001.003 --capec (MITRE CAPEC STIX bundle, no pattern maps to T1001.003)
- CVE: none found — searched: ATT&CK T1001.003 page, FakeTLS repository (a tool, no vulnerability)

### Rules 1093550, 1093551 and 1093552 — T1496 Resource Hijacking (XMRig Stratum mining)

**Attack.** The adversary drops XMRig on a host and points it at a mining pool. XMRig connects over TCP and speaks Stratum, newline-delimited JSON-RPC: a login with the wallet, password and its user agent, then job notifications from the pool, share submissions with job id, nonce and result hash, and periodic keepalived calls.

**Signal.** TCP client to server, cleartext JSON. Rule 1093550: a "login" method with an "agent" parameter containing "XMRig/". Rule 1093551: a "submit" method with "job_id", "nonce" and "result" members (any Stratum miner). Rule 1093552: the "keepalived" method (XMRig's own). Ordinary JSON-RPC services do not use these method names with these members.

**Rule logic.** `alert tcp`, `flow:to_server,established`; content "XMRig/" + content `"agent"` + pcre `/"method"\s*:\s*"login"/` (1093550); contents `"job_id"`, `"nonce"`, `"result"` + pcre `/"method"\s*:\s*"submit"/` (1093551); content `"keepalived"` + pcre `/"method"\s*:\s*"keepalived"/` (1093552). The pcre allows whitespace because the lab generator writes `"method": "login"` while XMRig's rapidjson writes it compact; no port is pinned (pools use 3333, 4444, 5555, 443…).

**Look-alikes.** Other JSON-RPC (Ethereum nodes, Bitcoin RPC, LSP) use different method names; the lab benign (ping/status/get_info/version on port 3333) gave 0 alerts, as did the 12 default scenarios. Mining by other miners triggers 1093551 by design.

**Evasions.** Stratum over TLS (pools on 443, XMRig "tls": true) hides everything; a custom agent string (--user-agent) evades 1093550 but not 1093551/1093552; a mining proxy inside the network moves the traffic.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1496/ — resource hijacking for cryptomining
- Attack: https://raw.githubusercontent.com/xmrig/xmrig/05dd6dcc406799ba21914c2384f51cb2d59b45ce/src/base/net/stratum/Client.cpp — XMRig Stratum client: login/agent, submit params, keepalived
- Detection: none found — searched: ATT&CK T1496 detection strategy DET0267 (CPU plus mining-pool connections, no packet content)

**References.**
- ATT&CK: T1496 https://attack.mitre.org/techniques/T1496/ — Resource Hijacking
- CAPEC: none found — searched: fetch_intel.py T1496 --capec (MITRE CAPEC STIX bundle, no pattern maps to T1496)
- CVE: none found — searched: ATT&CK T1496 page (no vulnerability)

### Rule 1093560 — T1537 Transfer Data to Cloud Account (OneDrive, presence-only)

**Attack.** The adversary syncs, shares or uploads victim data to a OneDrive account they control. The transfer is ordinary HTTPS to Microsoft's OneDrive service, so the content and the destination account are encrypted.

**Signal.** TLS ClientHello, client to server: the server_name extension carries the host name "onedrive.live.com" (entry `00 00 11` = host_name type 0, length 17, per RFC 6066 section 3). This shows only that the consumer OneDrive service is being used; it is not distinctive of an attack.

**Rule logic.** `alert tcp`, `flow:to_server,established`, `ssl_state:client_hello`, content `|00 00 11|onedrive.live.com` (fast_pattern). The length prefix keeps names such as xonedrive.live.com.evil from matching.

**Look-alikes.** Every benign use of consumer OneDrive in a browser or the sync client matches: this is a presence-only rule. 0 alerts on the 12 default scenarios and the lab benign (www.example.com), which carry no OneDrive traffic.

**Evasions.** Encrypted Client Hello, OneDrive for Business hosts (*.sharepoint.com), the Graph API host, other providers, and any proxy that terminates TLS.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1537/ — transfer of data to another cloud account, OneDrive external sharing analytic AN1581
- Detection: https://www.rfc-editor.org/rfc/rfc6066.txt — SNI ServerName encoding read by the rule

**References.**
- ATT&CK: T1537 https://attack.mitre.org/techniques/T1537/ — Transfer Data to Cloud Account
- CAPEC: none found — searched: fetch_intel.py T1537 --capec (MITRE CAPEC STIX bundle, no pattern maps to T1537)
- CVE: none found — searched: ATT&CK T1537 page (legitimate service, no vulnerability)

## Captures with no rule

- **T1665-Hide_Infrastructure-HTTP (Metasploit behind a proxy).** The only tool constant on the wire is the stager URI: random base64url characters (`rand_text_base64url`, https://raw.githubusercontent.com/rapid7/metasploit-framework/e5ae2aa5121bcc419b131c3ed38cdbe8a6de7764/lib/rex/payloads/meterpreter/uri_checksum.rb line 133) chosen so their 8-bit checksum equals 92 (URI_CHECKSUM_INITW, line 12). Snort 3 rules have no arithmetic over buffer bytes, so checksum8 cannot be tested; the default user agent is random. The lab's URI `/aaa9` is 4 characters, while the source's minimum is 5 (URI_CHECKSUM_MIN_LEN, line 30), so it is not the real stager shape either. The proxy hop (`Via: 1.1 proxy.cdn.invalid`) is a standard HTTP header that forward proxies add (ASSUMED, no page fetched) and the host is lab-only. Hiding infrastructure is a property of where traffic goes, not of packet content. Sources: https://attack.mitre.org/techniques/T1665/, https://raw.githubusercontent.com/rapid7/metasploit-framework/e5ae2aa5121bcc419b131c3ed38cdbe8a6de7764/lib/rex/payloads/meterpreter/uri_checksum.rb.
- **T1573.002-Encrypted_Channel-SSL (Metasploit reverse_https / OpenSSL).** The payload is inside TLS. Metasploit's generated certificate has random subject, issuer, serial and validity (https://raw.githubusercontent.com/rapid7/rex-socket/eb1b53aa830474cc01939dc47397fb6021069d14/lib/rex/socket/ssl.rb lines 19-30, 40-47), so there is no certificate constant; the lab's CN is a lab value shared by every mode. What is left is "ClientHello without SNI + self-signed certificate", a tls-heuristic that the look-alike scenarios tls-nosni and rdp-tls are built to carry (ASSUMED from the skill's lab-traffic reference: TLS without SNI and RDP over TLS; the scenario contents were not inspected), which would make the rule at most PARTIAL with a high base rate. Judged not defensible. Sources: https://attack.mitre.org/techniques/T1573/002/, https://raw.githubusercontent.com/rapid7/rex-socket/eb1b53aa830474cc01939dc47397fb6021069d14/lib/rex/socket/ssl.rb.
- **T1218.010-System_Binary_Proxy_Execution-TLS (regsvr32 /i:URL scrobj.dll).** The capture's protocol column says TLS, so the scriptlet fetch is encrypted: the `.sct` path, the `<scriptlet>` body and the regsvr32 user agent are invisible, and only an arbitrary SNI remains (SKILL.md edge case: payload inside TLS is a GAP). The cleartext-HTTP variant in the lab (`GET /backdoor.sct`, `<scriptlet>` response) is detectable but was deliberately not targeted, per the fairness rule. Sources: https://attack.mitre.org/techniques/T1218/010/, https://lolbas-project.github.io/lolbas/Binaries/Regsvr32/.
- **T1567.002-Exfiltration_over_Web_Service-TCP (Google Drive).** The only visible signal is the SNI `www.googleapis.com`. Google's Drive upload guide shows uploads go to `https://www.googleapis.com/upload/drive/v3/files` (https://developers.google.com/drive/api/guides/manage-uploads), but the Google API discovery directory (https://www.googleapis.com/discovery/v1/apis) lists other APIs on the same host (compute, oauth2, besides drive), so the host is shared at least with Google OAuth2 (sign-in) and Compute API clients (6 of the 523 directory entries name www.googleapis.com: drive, compute, oauth2). A rule on it would fire on Google sign-in traffic, so it is not even a presence signal for Drive: no rule. Sources: https://attack.mitre.org/techniques/T1567/002/ and the two Google pages above.
- **T1585.001-Establish_Accounts-TCP (creating social-media accounts).** Creating an account on Facebook, GitHub or Microsoft is ordinary user activity with no adversary marker; real sign-up pages are HTTPS (ASSUMED, no page fetched), so only SNIs such as github.com or www.facebook.com, which all users visit, would be seen. The lab's cleartext POST /signup with a brand Host header does not exist in real traffic. ATT&CK's detection guidance for this technique is social-media monitoring, not packet content. Source: https://attack.mitre.org/techniques/T1585/001/.
- **T1104, RDP element.** The capture lists RDP and Covenant; only the Covenant HTTP element has rules. An RDP session as the remote-access stage is ordinary RDP (the benign-noise `rdp` and `rdp-tls` scenarios show exactly that).

## Deviations

- **Skill steps skipped (task forbids git, unattended run):** repo sync/stash, Step 7 (`register_test.sh`, `regression.sh`) and Step 9 (PR); rules written straight into the bundle's `rules/` folder, not a rules repo with `tests/`. One work dir instead of one `$WORK` per rule; the seven-part explanations live in this report (not separate `attack-signal.md` files).
- **Container label:** the task gave `SRG_DOCKER_LABEL=attack-us26-b3r-snort-g3`, which `srg_docker.sh` rejects (it needs key=value: "--label takes key=value"); used `attack-us26-b3r=snort-g3`.
- **Capture profiles:** not regenerated with `--cyberlab` (that would rewrite `out/profiles/` in the shared G3 labs); the existing profiles were checked in place on each rule's attack and lab benign trace.
- **Lab vs source differences handled:** XMRig JSON spacing (lab `"method": "login"`, source compact) → whitespace-tolerant pcre; Sandcat header case (lab lowercase, Go canonical) → case-insensitive; FakeTLS command direction (lab client→server, upstream server→client) → 1093542 direction-agnostic.
- **Untested:** the 1093541 look-alike (benign TLS 1.3 with separate-segment records); the Sandcat exfil upload path; Stratum over TLS.
- **Checksums:** the lab captures need `-k none`; with Snort's default `-k all` no rule fires on them.
- **Git:** one `git log --oneline -1` was run in `$SRG` on the DGX to note the branch commit (b2b91ce), against the task's no-git rule; read-only, nothing changed.
- **Unlabelled containers:** the first tshark batch (3 containers, cyberlab/tools:local, `--rm`) ran without the `attack-us26-b3r=snort-g3` label; all later containers were labelled.
- **Caldera lab vs source:** the trace has three `POST /beacon` (f6, f28, f40); 1093520 fired on two. f28, the results beacon, has a body starting `SU5F`, not `eyJ`: the lab did not base64-encode a JSON document there, while api.go always sends base64(json.Marshal(profileCopy)) (lines 124 and 203). The rule follows the source, so the lab's exfil-like request is missed by design and the lab trace is unfaithful at that frame.
- **1093560 comment edit:** the rule's Constants comment was reworded (a `;` turned into `,`) after `t1537-i1` and `p1537`; the rule text is unchanged. the Sources comment was then aligned with the report; `t1537-i3` re-ran the full gate on the delivered file (rule sha256 58839ebfa996, same as in its summary.txt): 3 attack alerts, 0 on all 35 gating traces, RESULT PASS.
- Time used: about 35 minutes of the 90.
