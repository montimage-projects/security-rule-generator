# Suricata rules for US26 batch 3 re-run, group G3 (C2, encrypted channels, cloud services)

Result: PARTIAL — 6 rule files (9 sids) in `examples/2026-12-06-attack-us26-batch3-rerun/rules-suricata/`, each `RESULT PASS` on its lab attack trace and 0 alerts on all 12 default benign scenarios; 4 captures have no rule (reasons below). PARTIAL because the traces are reimplementations (no real attack tool binary), T1218.010's rule covers only the clear-text variant of a TLS capture, and Step 7 (tests/ registration) was not run (no repo writes besides the rule files).

- **Writer:** suricata-G3 (blind, unattended), skill `skills/suricata-rule-generator` v1.10.0 from the re-run worktree.
- **Engine:** Suricata 7.0.17, `INFO image jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51 0b51818c4e0a 7.0.17` (Lua and JA3/JA4 built in), run on the DGX through `$SRG/skills/suricata-rule-generator/scripts/{suricata.sh,test_rule.sh}`, checksum mode none (`-k none`), `HOME_NET=any EXTERNAL_NET=any` (no rule uses the variables, so no `--var HOME_NET=198.51.100.160/28` was needed).
- **Containers:** label `attack-us26-b3r-suricata-g3=true` (the wrappers need key=value, so the bare name from the brief became the key), `SRG_MAX_CONTAINERS=3`.
- **Sids used:** 1094520, 1094521, 1094525, 1094526, 1094530, 1094535, 1094536, 1094540, 1094545 (range 1094520–1094589).

## Fairness statement

- **Given:** the ten G3 capture metadata lines (technique id, capture name, tactic, description, protocol column, tool).
- **Looked at:** the skill and its references; the G3 lab README (`lab/shared/G3/README.md`); the G3 lab traces and their payload/jsonl definitions under `~/experiments/attack-us26-b3/labs/G3/` (tshark on the lab captures); the default benign set and batch-2 lab traces as negatives; public sources fetched in this run (listed per technique); the ET Open Suricata 7.0.3 rule files `emerging-malware`, `emerging-coinminer`, `emerging-info`, `emerging-hunting` (detection sources / existing-rule comparison).
- **Not touched:** `~/datasets/`, any US26 or CSE-CIC-IDS2018 pcap/CSV, the paper's per-technique results, every earlier batch-3 rule/report/result (`examples/2026-12-06-attack-us26-batch3/{rules,mmt-rules,rules-suricata,rulegen,evidence,report.md}`, `examples/2026-12-06-engine-limits-us26/`, plugin-generator `docs/use-cases/us26-batch3/`), GitHub issues, other writers' work dirs and rule files.
- **Incidental exposures (recorded, not used):** (1) an `ls` of `~/experiments/attack-us26-b3r/rulegen/` showed the directory names `snort-G1`, `suricata-G1`, and the same command also ran `ls` on `rulegen/suricata-G1` itself, which printed nothing (empty at that time); no file there was opened. (2) `ls -la` of the shared `rules-suricata/` folder after writing my files listed the **file names** of other writers' rules (sids 10944xx, 10945[9]x, 10946xx); none was opened or read, and nothing of them reached my work dir.

## Lab method and provenance

All attack traces are the batch-3 G3 lab captures (cyberlab v1.8.0 labs on the DGX, internal bridge 198.51.100.64/27, digest-pinned images, every trace `cyberlab verify` ok). They are **reimplementations**: stdlib clients/servers emitting the documented wire bytes of each tool from its public source at a pinned commit; no attack binary ran. Benign/negative traces are real-protocol lab captures. I generated no new trace (no files under `lab/suricata/G3/`).

| Trace (DGX `~/experiments/attack-us26-b3/labs/G3/<lab>/out/`) | Kind | sha256 (12) | frames | Used for |
|---|---|---|---|---|
| g3-http-c2/caldera.pcap | reimplementation (Sandcat api.go @1a688193) | e6e0f8197c35 | 46 | T1041 attack |
| g3-http-c2/covenant.pcap | reimplementation (Covenant DefaultHttpProfile @15b1fad3) | 737a54b624ca | 32 | T1104 attack |
| g3-http-c2/msf-http.pcap | reimplementation (MSF uri_checksum @e5ae2aa5) | 82139c25c6a7 | 30 | T1665 (no rule) / negative |
| g3-http-c2/regsvr32.pcap | reimplementation (clear-text .sct fetch) | 54031d9054af | 20 | T1218.010 attack (clear-text variant) |
| g3-http-c2/social.pcap | reimplementation | dbc6011eddad | 36 | T1585.001 (no rule) / negative |
| g3-http-c2/benign.pcap | real HTTP browsing | b97e8df7c722 | 62 | benign (same protocol) |
| g3-tls-c2/msf-tls.pcap | reimplementation over real TLS 1.2 | 371ab88bf3c2 | 45 | T1573.002 (no rule) / negative |
| g3-tls-c2/cloud-onedrive.pcap | reimplementation over real TLS 1.2 (SNI marker) | 03c3f838a2c4 | 44 | T1537 attack |
| g3-tls-c2/cloud-gdrive.pcap | reimplementation over real TLS 1.2 (SNI marker) | c947126c0206 | 44 | T1567.002 (no rule) / negative |
| g3-tls-c2/benign.pcap | real TLS 1.2 | d64cfe72abf4 | 58 | benign (same protocol) |
| g3-faketls/attack.pcap | reimplementation (FakeTLS client.c/server.go @a8895ce, glibc rand() reimplemented) | b88e47d059ed | 29 | T1001.003 attack |
| g3-faketls/benign.pcap | real TLS 1.2 | efeaf008a0be | 43 | benign |
| g3-xmrig-stratum/attack.pcap | reimplementation (XMRig Client.cpp @05dd6dcc) | 73c413a38c1c | 19 | T1496 attack |
| g3-xmrig-stratum/benign.pcap | real JSON-RPC | 9f514af0dd08 | 19 | benign |

Strength, class and attached/excluded scenarios were fixed before the first replay and nothing was moved after an alert (no rule alerted on any benign trace). Default benign set (12, all attached as `--benign`, 0 alerts required, except `http-exe-download` which runs as `--extra` for the file-download-policy rule 1094540): win-keepalive, tls-retry-reset, tls-retry-reset-nat, browser-cdn-burst, dns, rdp, smb, internet-scan (benign-noise, `~/experiments/attack-us26-b2/refresh/labs/benign-noise/out/`) + dns-cdn, rdp-tls, tls-nosni, http-exe-download (look-alikes, `~/experiments/attack-us26-b3r/traces/benign-lookalikes/`). No G3 rule's class is named in an exclusion row, so all 8 benign-noise scenarios gate every rule. Extra negatives, also gating as `--benign`: every other G3 lab trace (attack traces of the other techniques and the lab benigns) and every batch-2 lab trace in `~/experiments/attack-us26-b2/refresh/labs/{samba-ad,forced-auth,loic}/out/` (20 traces: samba-ad 7, forced-auth 9, loic 4; used from the `labs/.../out/` copies because those carry the `verify.json` that `test_rule.sh` checks; their sha256 equals the `traces/` copies).

Test commands (DGX, work dir `~/experiments/attack-us26-b3r/rulegen/suricata-G3/`, wrapper `run.sh` which only assembles the trace list): `test_rule.sh --rule <file> --sid <sids> --attack <lab trace> --benign <45 traces> [--extra http-exe-download.pcap] --evidence evidence/<label>`. Evidence: `evidence/T1041-iter1`, `evidence/combined-iter1` (all other sids in one file, scoped `--attack sid=pcap`), and one `evidence/<technique>-iter1` per rule file.

## Per-technique results

Benign alerts = sum over the 12 default scenarios + same-lab benign + all other negatives (45 traces per run).

| Capture | Rule file / sids | Strength | Attack alerts (lab trace) | Default 12 scenarios | Other benign/negatives (33) | Gate |
|---|---|---|---|---|---|---|
| T1041-Exfiltration_Over_C2_Channel-HTTP | 1094520 (sids 1094520, 1094521) | signature | 1094520: 3 (caldera.pcap f6,f28,f40); 1094521: 1 (f16) | 0 | 0 | RESULT PASS |
| T1104-Multi-Stage_Channels | 1094525 (sids 1094525, 1094526) | signature | 1094525: 3 (covenant.pcap); 1094526: 1 | 0 | 0 | RESULT PASS |
| T1665-Hide_Infrastructure-HTTP | no rule | — | — | — | — | GAP (see below) |
| T1573.002-Encrypted_Channel-SSL | no rule | — | — | — | — | no defensible signal |
| T1001.003-Data_Obfuscation-TLS | 1094530 | signature | 2 (faketls attack.pcap) | 0 | 0 | RESULT PASS |
| T1496-Resource_Hijacking | 1094535 (sids 1094535, 1094536) | signature (1094535); policy (1094536), as on the file's Strength line | 1094535: 1; 1094536: 1 | 0 | 0 | RESULT PASS |
| T1218.010-System_Binary_Proxy_Execution-TLS | 1094540 | policy; class file-download-policy | 2 (regsvr32.pcap, clear-text variant) | 0 (11 gating) + http-exe-download --extra: 0 | 0 | RESULT PASS (clear-text variant only) |
| T1537-Transfer_Data_to_Cloud_Account-TCP | 1094545 | presence-only | 3 (cloud-onedrive.pcap) | 0 | 0 | RESULT PASS |
| T1567.002-Exfiltration_over_Web_Service-TCP | no rule | — | — | — | — | no defensible signal |
| T1585.001-Establish_Accounts-TCP | no rule | — | — | — | — | no defensible signal |

Per-file confirmation runs: each shipped file alone, 46 traces (1 attack + 45 benign/negative, http-exe-download as --extra for 1094540): T1041-iter1 RESULT PASS (90 benign verdicts PASS), T1104-iter1 RESULT PASS (90) and T1104-iter2 after a header-comment-only edit (see Deviations), T1001.003-iter1 RESULT PASS (45), T1496-iter1 RESULT PASS (90), T1218.010-iter1 RESULT PASS (44 + NOTE extra http-exe-download 0) and T1218.010-iter2 after pinning the LOLBAS source URL in the header comment (same verdicts), T1537-iter1 RESULT PASS (45). Evidence in `~/experiments/attack-us26-b3r/rulegen/suricata-G3/evidence/<label>/summary.txt` (command line, every check line, sha256 of rule and traces).

Rule file sha256 (as shipped):
```
7e4317ae5aa5b3fd4a0c85bb84f7a67999f4d7059c31bbe44e77b143e4b07b78  1094520.T1041-Exfiltration_Over_C2_Channel-HTTP.rules
a1d7e743560aa1d1df26e87f3497016e39493bb4d1166735ec0a914d226d4aeb  1094525.T1104-Multi-Stage_Channels.rules
11014ce7875f873b7fef53c03233951d98fd02cc164fc9366bcb459729642bfe  1094530.T1001.003-Data_Obfuscation-TLS.rules
48448baf7441b188baf919aa37e4f754cb000e3134160ad5250ade7305c09ba4  1094535.T1496-Resource_Hijacking.rules
5c09371c9e632c3674db6409b6b59fb37c47071b19375315af5d3542dd0d1df1  1094540.T1218.010-System_Binary_Proxy_Execution-TLS.rules
9cefbdc996ce98dabd8ca285ad82f1fb3c283e59f5db9d5dfab1ac6535fe51bf  1094545.T1537-Transfer_Data_to_Cloud_Account-TCP.rules
```

## Rules by strength
| Rule | Strength | Class | Look-alike scenarios | Look-alike estimate |
|---|---|---|---|---|
| 1094520 | signature | — | dns-cdn 0, rdp-tls 0, tls-nosni 0, http-exe-download 0 (all --benign) | — |
| 1094525 | signature | — | dns-cdn 0, rdp-tls 0, tls-nosni 0, http-exe-download 0 (all --benign) | — |
| 1094530 | signature | — | dns-cdn 0, rdp-tls 0, tls-nosni 0, http-exe-download 0 (all --benign) | — |
| 1094535 | signature | — | dns-cdn 0, rdp-tls 0, tls-nosni 0, http-exe-download 0 (all --benign) | — (sid 1094536 in the same file fires on any CryptoNote Stratum share submission, i.e. on any clear-text Monero mining, which is the policy event itself) |
| 1094545 | presence-only | — | dns-cdn 0, rdp-tls 0, tls-nosni 0, http-exe-download 0 (all --benign; no class tag names a look-alike) | every browser session to the OneDrive consumer web UI: on a Windows estate where users open OneDrive in a browser, tens to hundreds of flows per user per day; the OneDrive sync client mostly uses other hosts (*.onedrive.com, *.files.1drv.com) and does not match the exact SNI |
| 1094540 | policy | file-download-policy | http-exe-download 0 (--extra, base rate 0: the scenario serves an executable, not a scriptlet); dns-cdn 0, rdp-tls 0, tls-nosni 0 (--benign) | — |

## How the attack works and how the rule detects it

### Rules 1094520 and 1094521 — T1041 Exfiltration over the Caldera Sandcat HTTP C2 channel

**Attack.** A MITRE Caldera Sandcat agent talks to its C2 server over HTTP. Every beacon and every set of command results is a POST to `/beacon` whose body is the base64 encoding of the agent profile JSON with the results attached, so data the operator collects leaves inside the normal C2 traffic. The agent also fetches payloads with a POST to `/file/download` carrying `File`, `Platform` and `Paw` request headers.

**Signal.** Clear-text HTTP, client to server. Sid 1094520: method POST, normalised URI exactly `/beacon` (7 bytes), request body made only of base64 characters (at least 16, optional `=` padding). Sid 1094521: method POST, URI exactly `/file/download`, request header names `File`, `Platform` and `Paw` (case-insensitive: Go canonicalises them, the lab sends lower case). Distinctive because the URIs and header names are hard-coded in gocat/contact/api.go and the body is pure base64 (api.go line 203), while ordinary `/beacon` analytics endpoints (navigator.sendBeacon) receive JSON or form data.

**Rule logic.** `alert http`, `flow:established,to_server`; `http.method` "POST"; `http.uri` with `bsize` and the exact path as fast pattern; 1094520 adds a `http.request_body` pcre `^[A-Za-z0-9+/]{16,}={0,2}$`; 1094521 adds three `http.header_names` contents framed by CRLF. One alert per matching request.

**Look-alikes.** Web analytics beacons POSTed to `/beacon` (JSON bodies, rejected by the base64 pcre); generic file APIs at `/file/download` (no Platform/Paw headers). None of the 45 benign traces alerted. Tests showed the lab's exfil beacon (f28) carries base64 of plain text rather than of JSON; the rule matches it anyway because it checks the base64 alphabet, not the decoded JSON start (`eyJ`) that ET's rule requires.

**Evasions.** Sandcat over HTTPS (the C2 URL may be https; api.go line 89 even disables certificate checks) hides everything; a changed `API_BEACON` path or a custom contact (DNS, SMB, websocket) avoids both sids; exfil through the separate `/file/upload` multipart endpoint (api.go lines 136-152) is not covered (no lab trace for it).

**Sources.**
- Attack: https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/contact/api.go — Sandcat HTTP contact: /beacon, base64 body, /file/download headers, /file/upload.
- Attack: https://attack.mitre.org/techniques/T1041/ — Exfiltration Over C2 Channel.
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-malware.rules — ET MALWARE Golang/Sandcat Plugin Activity (POST), sid 2043217 (POST /beacon, Go UA, body starting eyJ).

**References.**
- ATT&CK: T1041 https://attack.mitre.org/techniques/T1041/ — Exfiltration Over C2 Channel
- CVE: none found — searched: ATT&CK T1041 page, Sandcat source, ET rule metadata

### Rules 1094525 and 1094526 — T1104 Multi-Stage Channels (Covenant Grunt HTTP element)

**Attack.** A Covenant Grunt implant, one stage of a multi-stage C2 chain (the capture also lists RDP), polls its HTTP listener using the DefaultHttpProfile: GET or POST to `/en-us/index.html`, `/en-us/docs.html` or `/en-us/test.html`, a Cookie `ASPSESSIONID={GUID}; SESSIONID=1552332971750`, and POST bodies `i=a19ea23062db990386a3a478cb89d52e&data={DATA}&session=75db-99b1-25fe4e9afbe58696-320bea73` carrying the base64 tasking messages.

**Signal.** Clear-text HTTP, client to server. Sid 1094525: `http.cookie` holding `SESSIONID=1552332971750` and `ASPSESSIONID=`. Sid 1094526: a POST body starting `i=a19ea23062db990386a3a478cb89d52e&data=`. Distinctive because both values are literal constants of the default profile; a real ASP site issues random session ids, never this fixed 13-digit value or this fixed `i=` token.

**Rule logic.** `alert http`, `flow:established,to_server`; 1094525: `http.cookie` content (fast pattern) plus a second content; 1094526: `http.method` POST, `http.request_body` content with `startswith`.

**Look-alikes.** Real IIS/ASP applications send `ASPSESSIONID...` cookies with random values; the fixed SESSIONID value tells them apart. No benign trace alerted.

**Evasions.** Any custom Covenant profile (operators commonly change URLs, cookie and body template), HTTPS listeners, and SMB/TCP Grunts; the RDP stage of the capture is not covered at all (an RDP session has no tool constant: no rule).

**Sources.**
- Attack: https://raw.githubusercontent.com/cobbr/Covenant/15b1fad37f29affb75c4652566d0123c20d5afd9/Covenant/Data/Profiles/DefaultHttpProfile.yaml — Covenant DefaultHttpProfile (URLs, Cookie, POST template).
- Attack: https://attack.mitre.org/techniques/T1104/ — Multi-Stage Channels.
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-malware.rules — ET MALWARE Covenant Framework Default HTTP Beacon, sid 2027792 (POST /en-us/ with i=...&data=...&session=).

**References.**
- ATT&CK: T1104 https://attack.mitre.org/techniques/T1104/ — Multi-Stage Channels
- CVE: none found — searched: ATT&CK T1104 page, Covenant profile, ET rule metadata

### Rule 1094530 — T1001.003 FakeTLS protocol impersonation

**Attack.** FakeTLS (raykaryshyn/FakeTLS) disguises a reverse shell as TLS 1.3: the client sends a hand-built ClientHello, the server answers with a random-filled ServerHello and fixed-length fake encrypted records, and the shell then runs RC4-encrypted inside records typed as TLS application data. No real key exchange takes place.

**Signal.** TCP, client to server, the first bytes of the connection. A ClientHello (`16 03 01`, handshake type `01`) with a 32-byte session id, the fixed cipher list `00 08 13 02 13 03 13 01 00 ff` with null compression, and a key_share extension (`00 33 00 26 00 24 00 1d 00 20`) whose first four public-key bytes equal client_random[0], session_id[0], client_random[1], session_id[1]. client.c seeds glibc with `srand(time(0))` before drawing the key (lines 61-64) and again before drawing random and session id alternately (lines 77-81), so within the same second the key is the interleave of random and session id. Distinctive because a real TLS stack draws these from a CSPRNG independently: the four-byte coincidence has probability 2^-32 per handshake. The static cipher list and extension block alone are not distinctive (they equal a stock OpenSSL 3 client restricted to TLS 1.3), which is why the rule requires the interleave.

**Rule logic.** `alert tcp`, `flow:established,to_server`; anchored contents at offsets 0, 5, 43 and 76 (cipher list as fast pattern); four `byte_extract` of the bytes at offsets 11, 44, 12, 45; the key_share header content (offset ≥ 88); four relative `byte_test` equalities on the following key bytes.

**Look-alikes.** OpenSSL 3 TLS-1.3-only clients (`openssl s_client -tls1_3`) send the same cipher list and extension block but independent random/key bytes, so the byte_tests should fail; this look-alike is UNTESTED (no such trace was captured). The byte_tests are not vacuous: a control copy of the rule (sid 1094589, work dir only, `ctrl-1094589-faketls-mutated.rules`) testing key bytes 4-7 instead of 0-3 against the same extracted values gave 0 alerts on the attack trace, while the shipped rule gave 2 (`suricata.sh replay`, evidence `evidence/ctrl-mutated`, `evidence/ctrl-orig`). tls-nosni, rdp-tls and the TLS benigns gave 0 alerts.

**Evasions.** A client that crosses a second boundary between the two `srand(time(0))` calls breaks the interleave (rare, microseconds apart); a modified client that seeds once or uses another RNG, or another cipher list, evades; the server side (random-filled, lengths copied from a real handshake) is not used because it equals a genuine TLS 1.3 server shape.

**Sources.**
- Attack: https://raw.githubusercontent.com/raykaryshyn/FakeTLS/a8895ce19251b648d2e215c9b960f34e03f7be2a/client.c — FakeTLS client ClientHello construction and srand/rand use.
- Attack: https://attack.mitre.org/techniques/T1001/003/ — Protocol or Service Impersonation.
- Detection: none found — searched: ET Open emerging-malware.rules (its FakeTLS rules target ToneShell, a different tool), web search

**References.**
- ATT&CK: T1001.003 https://attack.mitre.org/techniques/T1001/003/ — Data Obfuscation: Protocol or Service Impersonation
- CVE: none found — searched: ATT&CK T1001.003 page, FakeTLS repository

### Rules 1094535 and 1094536 — T1496 Resource Hijacking (XMRig Stratum)

**Attack.** The adversary downloads and runs the XMRig Monero miner on a victim. XMRig logs in to a mining pool over the Stratum JSON-RPC protocol (`login` with wallet, password and its agent string), receives jobs, and submits shares (`submit` with job_id, nonce and result), turning the victim's CPU into the attacker's revenue.

**Signal.** Clear-text Stratum over TCP, client to server. Sid 1094535: a JSON-RPC request with `"method":"login"` and `"agent":"XMRig/...` (whitespace around the colon allowed). Sid 1094536: a `"method":"submit"` request with `job_id`, an 8-hex-digit `nonce` and a 64-hex-digit `result`. Distinctive because the agent is XMRig's own `APP_NAME/APP_VERSION (OS arch) libuv/...` string and the submit shape is the CryptoNote share format; no business JSON-RPC service carries either.

**Rule logic.** `alert tcp`, `flow:established,to_server`; contents for the JSON keys (fast pattern `XMRig/` resp. `"job_id"`), then pcre for the method value and, for 1094536, the hex lengths of nonce and result.

**Look-alikes.** Generic JSON-RPC on the same port (lab benign: ping/status/get_info) gave 0 alerts. Sid 1094536 also matches other CryptoNote miners and legitimate, sanctioned mining; it is a policy-grade match (mining is the event).

**Evasions.** Stratum over TLS (XMRig supports `tls: true` pools) hides both; a rebuilt or patched XMRig with another APP_NAME or `--user-agent` evades 1094535 but not 1094536; mining through a proxy that speaks another protocol evades both. The download of the miner (the capture's "download and execute") is not covered.

**Sources.**
- Attack: https://raw.githubusercontent.com/xmrig/xmrig/05dd6dcc406799ba21914c2384f51cb2d59b45ce/src/base/net/stratum/Client.cpp — XMRig Stratum client: login params (line 644-654) and submit params (lines 219-249).
- Attack: https://raw.githubusercontent.com/xmrig/xmrig/05dd6dcc406799ba21914c2384f51cb2d59b45ce/src/base/kernel/Platform_unix.cpp — createUserAgent, "%s/%s (Linux ..." (line 51), with https://raw.githubusercontent.com/xmrig/xmrig/05dd6dcc406799ba21914c2384f51cb2d59b45ce/src/version.h APP_NAME "XMRig" (line 12).
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-coinminer.rules — ET COINMINER Crypto Coin Miner Login (method login + agent).

**References.**
- ATT&CK: T1496 https://attack.mitre.org/techniques/T1496/ — Resource Hijacking
- CVE: none found — searched: ATT&CK T1496 page, XMRig source

### Rule 1094540 — T1218.010 Regsvr32 remote COM scriptlet (clear-text variant)

**Attack.** `regsvr32 /s /n /u /i:<URL>.sct scrobj.dll` makes Windows download a remote COM scriptlet and execute the script inside it through the signed regsvr32 binary (Squiblydoo), bypassing application allow-listing.

**Signal.** HTTP, server to client, clear-text variant only: a response body containing a script-component root element (`<scriptlet` or `<component`), a `<registration` element and a `<script` block. Distinctive because this is a Windows Script Component definition, a format web servers have no reason to deliver to a client. **Assumption:** the capture's protocol column is TLS; over TLS the scriptlet is encrypted and only the server name is visible, which carries no tool constant, so the TLS capture has no defensible signal and this rule is not expected to fire on it. The rule is shipped for the clear-text variant reproduced in the lab.

**Rule logic.** `alert http`, `flow:established,to_client`; `file.data` content `<registration` (nocase, fast pattern), pcre `<(?:scriptlet|component)[\s>]` (case-insensitive), content `<script` after it.

**Look-alikes.** http-exe-download (an executable over clear-text HTTP) gave 0 alerts as `--extra`; HTML pages with `<script` lack `<registration`. Legitimate .sct/.wsc delivery over the internet is rare.

**Evasions.** HTTPS URLs (the dataset's variant), compression or chunking the engine fails to decode, scriptlets loaded from a local path or SMB share, and obfuscated XML that splits the tag names.

**Sources.**
- Attack: https://raw.githubusercontent.com/LOLBAS-Project/LOLBAS/db83c335cbba9861f2e0b3e42a2b89e0f42ca51d/yml/OSBinaries/Regsvr32.yml — LOLBAS Regsvr32: remote .sct execution with scrobj.dll (line 7).
- Attack: https://attack.mitre.org/techniques/T1218/010/ — System Binary Proxy Execution: Regsvr32.
- Attack: https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/windows-scripting/7531dsc9(v=vs.84) — Script Component File Contents: `<component>`, `<registration>`, `<script>` elements.
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-malware.rules — ET MALWARE Likely Malicious Windows SCT Download and Windows Scriptlet rules.

**References.**
- ATT&CK: T1218.010 https://attack.mitre.org/techniques/T1218/010/ — System Binary Proxy Execution: Regsvr32
- CVE: none found — searched: ATT&CK T1218.010 page, LOLBAS Regsvr32 entry

### Rule 1094545 — T1537 Transfer Data to Cloud Account (OneDrive), presence-only

**Attack.** The adversary copies or shares collected data from the victim's OneDrive into another OneDrive account (or uploads it there) through the OneDrive web service, so the data leaves as ordinary HTTPS to Microsoft.

**Signal.** TLS, client to server: the ClientHello SNI is exactly `onedrive.live.com`. Not distinctive of an attack: it marks the use of the OneDrive consumer web service, which legitimate users reach every day. The capture's protocol column is TCP; on the wire this is TLS to the provider, which is what the rule targets.

**Rule logic.** `alert tls`, `flow:established,to_server`; `tls.sni` `bsize:17` content `onedrive.live.com` (nocase): one alert per TLS session.

**Look-alikes.** Every benign browser session to OneDrive web; the rule cannot tell it apart (presence-only). None of the 45 benign traces carries this SNI.

**Evasions.** The OneDrive sync client and API hosts (`*.onedrive.com`, `api.onedrive.com`, `*.files.1drv.com`), SharePoint/OneDrive for Business tenants (`*-my.sharepoint.com`), ECH or a proxy that hides the SNI, and any other cloud provider.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1537/ — Transfer Data to Cloud Account.
- Attack: https://learn.microsoft.com/en-us/sharepoint/required-urls-and-ports — Required URLs and ports for OneDrive consumer (onedrive.live.com in the destination host table).
- Detection: none found — searched: ET Open emerging-malware, emerging-info, emerging-hunting rule files (no onedrive.live.com SNI rule), web search

**References.**
- ATT&CK: T1537 https://attack.mitre.org/techniques/T1537/ — Transfer Data to Cloud Account
- CVE: none found — searched: ATT&CK T1537 page

## Captures with no rule

| Capture | Reason |
|---|---|
| T1665-Hide_Infrastructure-HTTP | The tool constant is Metasploit's URI checksum: the stager URI's checksum8 equals 92 (INITW) and session URIs 98 (CONN) (uri_checksum.rb lines 12-18, 40, https://raw.githubusercontent.com/rapid7/metasploit-framework/e5ae2aa5121bcc419b131c3ed38cdbe8a6de7764/lib/rex/payloads/meterpreter/uri_checksum.rb). Suricata content/pcre cannot sum bytes; a Lua script could (the image has Lua), but the skill's `suricata.sh` mounts only the combined rule file, so a Lua rule cannot be loaded or tested with the skill's harness: GAP. The lab's `/aaa9` URI and `Via: 1.1 proxy.cdn.invalid` are lab-only instances (the URI is random per payload; the proxy hop is the redirector's own), and Metasploit's user agent is randomised, so none of them is a defensible constant. Hiding infrastructure behind a proxy is by design indistinguishable from the proxy's normal traffic. Even with Lua, a checksum8 rule would be a heuristic with about a 1/256 base rate on short single-segment paths. |
| T1573.002-Encrypted_Channel-SSL | Metasploit's reverse_https handler generates a random certificate per listener (rex-socket ssl.rb lines 19-62, https://raw.githubusercontent.com/rapid7/rex-socket/eb1b53aa830474cc01939dc47397fb6021069d14/lib/rex/socket/ssl.rb: random state/name subject, random issuer, and the cert provider is replaceable, lines 66-74; I read only this default provider, not every handler path in metasploit-framework), and modern OpenSSL negotiates TLS 1.3 where the certificate is encrypted. The lab trace uses one self-signed certificate (O=Internet Widgits Pty Ltd, CN=WIN-7PACILN5L1G) shared with its own benign mode, so no certificate rule can be gated; the remaining shape (ClientHello without SNI) is a tls-heuristic that the tls-nosni and rdp-tls look-alikes carry too. Existing ET HUNTING rules 2031932 (issuer `CN=MetasploitSelfSignedCA`) and 2031933 (`Metasploit` in the subject) match strings that the default rex-socket provider (ssl.rb lines 19-31) never writes, so they do not describe a default reverse_https listener; not tested further. No defensible signal; a Rex subject/issuer-shape heuristic would need its own lab and is left as follow-up. |
| T1567.002-Exfiltration_over_Web_Service-TCP | The only clear-text marker is the SNI `www.googleapis.com` (Google Drive upload endpoint), but that host serves most Google APIs, so a match does not even show the use of Drive, let alone exfiltration. Not defensible even as presence-only. |
| T1585.001-Establish_Accounts-TCP | Creating social-media accounts is ordinary web registration over HTTPS (GitHub, Facebook, Microsoft accounts are HTTPS-only); the lab's clear-text `POST /signup` with a brand Host header does not occur on the real sites, and the TLS wire shows only the provider's SNI, identical to logging in or browsing. No defensible signal. |
| T1104 (RDP element) | An RDP session carries no tool constant; only the Covenant HTTP element has a rule (1094525). |

## Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Image | `suricata.sh info` | `INFO image jasonish/suricata:7.0.17@sha256:6f915ca6... 0b51818c4e0a 7.0.17` | — |
| Feasibility | `suricata --build-info` (Lua, JA3/JA4 yes); keywords used are standard Suricata 7 (http.uri, http.request_body, http.header_names, http.cookie, file.data, tls.sni, byte_extract, byte_test) | all loaded by lint | SUPPORTED (T1665 checksum: GAP) |
| Provenance | `test_rule.sh` | every attack/benign trace: lab capture, sha256 matches, cyberlab verify ok | PASS |
| Lint | `test_rule.sh` | each file: all rules loaded, 0 failed | PASS |
| Runtime | `test_rule.sh` | exit 0 on 46 traces per run | PASS |
| Detection | lab attack traces | see per-technique table | PASS |
| False positives | 12 default scenarios + 33 other negatives | 0 alerts for every sid | PASS |
| attack-signal check | `check_attack_signal.py --report <this report> --rule <file> --require-strength` | RESULT PASS for all 6 files (WARN only: the Microsoft Learn constants for 1094540 and 1094545 cite a page section or table, not a numbered line) | — |
| Regression / tests/ registration | — | not run: benchmark mode, no repo writes besides the rule files, no git | — (deviation) |
| Existing-rule search | ET Open 7.0.3 rule files | Sandcat (2043217), Covenant (2027792), XMRig/Stratum login, SCT download rules found and cited; no FakeTLS-tool or OneDrive rule | — |
| Profiles | `test_rule.sh --rule <file> --sid <sids> --attack <own lab attack> --benign <own lab benign> --profiles rule-test` (profiled copies already in each lab's `out/profiles/`), evidence `evidence/profiles-<id>/` | all 6 files RESULT PASS: checksum-bad and pcapng copies give the same verdict as the originals with `-k none`. NOTE for every attack trace: in Suricata's default mode (`checksum-checks: auto`) the original lab traces give 0 alerts because the lab captures carry bad TCP checksums (offload), so the evaluation must replay with `-k none` | PASS / NOTE (`-k none` needed) |

## Deviations

- **Combined gate run.** To fit the time budget, sids 1094525–1094545 were first gated together in one concatenated file (`g3-combined.rules`, my work dir only) with scoped `--attack sid=pcap`, then each shipped file was re-run on its own (results above). The rules are independent (no flowbits), so the combined run proves the same verdicts.
- **Container label** `attack-us26-b3r-suricata-g3=true` instead of the bare `attack-us26-b3r-suricata-g3` (the wrapper requires key=value). Two ad-hoc tshark/`--build-info` containers early in the run were started without the label (`--rm`, both exited).
- **No git, no repo sync, no next-sid, no Step 7/9:** as the brief requires; sids taken from the assigned range.
- **No CAPEC lookup** (optional; omitted for time).
- **No new lab traces** were generated; the Caldera `/file/upload` exfil path and the Metasploit certificate shape remain untested follow-ups.
- **Strength line of 1094535:** the file holds two alerting rules of different strength, so its `Strength:` line names both (`signature (sid 1094535); policy (sid 1094536: ...)`); `check_attack_signal.py` accepted it, and the *Rules by strength* row is keyed by the file id 1094535.
- **Header comment edit after testing:** 1094525's `Attack:` line first held angle-bracket placeholders that `check_attack_signal.py` rejected; the comment was reworded (rule options unchanged) and the file re-run as T1104-iter2. Likewise 1094540's LOLBAS URL was pinned from `master` to commit db83c335 (content identical) and the file re-run as T1218.010-iter2. Each shipped file's sha256 equals the rule sha256 in its last evidence `summary.txt` (the profile run of 1094540 used the pre-pin copy, which differs only in that comment URL).
- **Lab fidelity notes:** the lab's Caldera exfil beacon body (f28) is base64 of plain text, not of JSON as api.go builds it; the lab's Stratum JSON has spaces after the colons where rapidjson writes compact JSON; the lab's Caldera headers are lower case where Go canonicalises them. The rules accept both forms, so the source and the lab both match.
