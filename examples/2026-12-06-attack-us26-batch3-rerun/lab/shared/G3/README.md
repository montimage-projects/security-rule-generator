# G3 — C2, encrypted channels and cloud services (HTTP/TLS labs)

Issue **#91** batch 3, group **G3**. Isolated `cyberlab` labs that produce **real protocol traffic**
(attack + same-protocol benign modes) for 10 ATT&CK techniques, so Snort 3 / Suricata 7 / MMT-Security
rule writers can test detection rules on genuine packets. **This directory contains labs and traces only
— no detection rules.**

- **Purpose:** defensive IDS research. All realms, accounts, wallets, cookies and session ids are
  synthetic throwaway values on an internal Docker bridge; no real system, credential or malware.
- **No weapons:** detection-string / wire-marker traffic only. Transferred files are inert (the COM
  scriptlet only sets a string; the FakeTLS shell executes nothing; miner nonces/results are inert).
  No working exploit, shellcode or reverse shell.
- **Isolation:** every lab runs on an internal `inhibit_ipv4` bridge with **no egress**, TEST-NET-2
  ipam subnet **198.51.100.64/27**, digest-pinned base images; built per the cyberlab lab contract
  (mission.md / expect.json / docker-compose.yml / mechanism.md / provenance / verify). Every trace
  passed `cyberlab verify` and the `rule-test` capture-profile set (`checksum-bad`, `pcapng`) under
  `out/profiles/`.
- **Where built:** DGX (arm64, Ubuntu 24.04, Docker 29.2.1), cyberlab v1.8.0 @123cef8, TShark 4.2.5.
  Source traces on the DGX at `~/experiments/attack-us26-b3/traces/<lab>/<mode>.pcap` (+ `.provenance.json`,
  `.verify.json`, `profiles/`); labs at `~/experiments/attack-us26-b3/labs/G3/<lab>`;
  manifest `~/experiments/attack-us26-b3/traces/G3-MANIFEST.tsv`.

## Base images and tool versions (era 2024-01 .. 2026-05)

| Component | Pin | Role |
|---|---|---|
| nginx | `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | http-c2 victim |
| python | `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | tls/faketls/stratum victims + all generators (stdlib only; no runtime installs) |
| capture | `cyberlab/tools:local` (TShark 4.2.5, tcpdump 4.99.4, Python 3.12.13) | tcpdump sidecar |

Reproduced markers are taken from each tool's **public source at a pinned commit** (cited per lab).
No third-party attack-tool source is vendored here; only the upstream URL + commit is recorded, and a
small clean-room reimplementation emits the documented wire bytes. Every marker below was **confirmed
with tshark on the real captured trace** (frame numbers given); no constant is from memory.

## Trace summary (14 traces, all < 13 KB)

| lab | mode | technique | kind | a/b | pkts | sha256 (12) |
|---|---|---|---|---|---|---|
| g3-http-c2 | caldera | T1041 | reimplementation | attack | 46 | `e6e0f8197c35` |
| g3-http-c2 | msf-http | T1665 | reimplementation | attack | 30 | `82139c25c6a7` |
| g3-http-c2 | covenant | T1104 | reimplementation | attack | 32 | `737a54b624ca` |
| g3-http-c2 | regsvr32 | T1218.010 | reimplementation | attack | 20 | `54031d9054af` |
| g3-http-c2 | social | T1585.001 | reimplementation | attack | 36 | `dbc6011eddad` |
| g3-http-c2 | benign | - | real | benign | 62 | `b97e8df7c722` |
| g3-tls-c2 | msf-tls | T1573.002 | reimplementation | attack | 45 | `371ab88bf3c2` |
| g3-tls-c2 | cloud-onedrive | T1537 | reimplementation | attack | 44 | `03c3f838a2c4` |
| g3-tls-c2 | cloud-gdrive | T1567.002 | reimplementation | attack | 44 | `c947126c0206` |
| g3-tls-c2 | benign | - | real | benign | 58 | `d64cfe72abf4` |
| g3-faketls | attack | T1001.003 | reimplementation | attack | 29 | `b88e47d059ed` |
| g3-faketls | benign | - | real | benign | 43 | `efeaf008a0be` |
| g3-xmrig-stratum | attack | T1496 | reimplementation | attack | 19 | `73c413a38c1c` |
| g3-xmrig-stratum | benign | - | real | benign | 19 | `9f514af0dd08` |

Techniques covered (10): T1041, T1665, T1104, T1218.010, T1585.001 (lab g3-http-c2);
T1573.002, T1537, T1567.002 (lab g3-tls-c2); T1001.003 (g3-faketls); T1496 (g3-xmrig-stratum).

---

## Lab g3-http-c2 — HTTP C2 reimplementation markers (reimplementation)

**Runs:** victim `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` (answers 200 to everything, serves an INERT `*.sct`); generator
`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` stdlib HTTP client replaying `payloads/<mode>.jsonl`; tcpdump sidecar, tcp port 80.
Cleartext HTTP. One shared same-protocol benign mode (normal browsing).

| mode | technique | tshark-confirmed markers (frame #) | source @commit |
|---|---|---|---|
| caldera | T1041 Exfiltration Over C2 Channel | `POST /beacon` (base64 body) f6,28,40; `POST /file/download` + `file: sandcat.go` header f16 | Caldera Sandcat gocat/contact/api.go @1a688193ede137bb62d99084823fefd06d7f3e7d |
| msf-http | T1665 Hide Infrastructure | stager `GET /aaa9` (checksum8==92 URI_CHECKSUM_INITW) f4,14,24; proxy hop `Via: 1.1 proxy.cdn.invalid` | Metasploit uri_checksum.rb @e5ae2aa5121bcc419b131c3ed38cdbe8a6de7764 |
| covenant | T1104 Multi-Stage Channels | `GET /en-us/index.html` f4, `/en-us/docs.html` f14, `POST` f26; Cookie `ASPSESSIONID=...; SESSIONID=1552332971750`; body `i=a19ea23062db990386a3a478cb89d52e&...` | Covenant DefaultHttpProfile.yaml @15b1fad37f29affb75c4652566d0123c20d5afd9 |
| regsvr32 | T1218.010 Regsvr32 scriptlet | `GET /backdoor.sct` f4,14; response `<scriptlet><registration>` (inert) f6,16 | LOLBAS Regsvr32 (technique) |
| social | T1585.001 Establish Accounts: Social Media | `POST` Host `github.com` /signup f6, `www.facebook.com` /reg/ f18, `signup.live.com` /signup f30 | ATT&CK T1585.001 |
| benign | — (baseline) | normal GET /, /index.html, /assets/style.css, /search, /api/v1/status, POST /login; none of the attack markers | — |

**Notes.** MSF default UA is `Rex::UserAgent.random` (randomized) — **not** a fixed marker; the reliable
marker is the stager URI checksum. For T1218.010 the dataset labels the capture *TLS*; this lab reproduces
the **cleartext-HTTP** scriptlet fetch, where the `.sct` body and `<scriptlet>` markers are visible on the
wire. Over HTTPS only the SNI would be visible (see g3-tls-c2); writers decide which variant to rule on.
T1585.001 account creation is, on the wire, ordinary web account registration (brand name in the Host
header) — the benign browsing baseline is the discriminator writers must weigh.

## Lab g3-tls-c2 — real TLS 1.2, SNI + self-signed cert markers (reimplementation over real TLS)

**Runs:** victim `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` stdlib `ssl` TLS **1.2** server with a self-signed cert
(CN=WIN-7PACILN5L1G, subject==issuer); generator stdlib `ssl` client. TLS 1.2 is forced so the server
**Certificate message is cleartext** (TLS 1.3 encrypts it) and readable to a detector. Application data
stays encrypted and is not asserted on. tcp port 443.

| mode | technique | tshark-confirmed markers (frame #) | source |
|---|---|---|---|
| msf-tls | T1573.002 Encrypted Channel (SSL) | ClientHello **no SNI** f4,19,34; ServerHello+**Certificate (type 11)** cleartext f6,21,36; self-signed cert | Metasploit reverse_https / OpenSSL (real TLS) |
| cloud-onedrive | T1537 Transfer Data to Cloud Account | ClientHello SNI `onedrive.live.com` f4,18,33 | OneDrive (real TLS; SNI marker) |
| cloud-gdrive | T1567.002 Exfiltration over Web Service | ClientHello SNI `www.googleapis.com` f4,19,34 | Google Drive (real TLS; SNI marker) |
| benign | — (baseline) | ClientHello SNI `www.example.com`; no cloud/C2 SNI | — |

**Notes (no plausible distinct wire signal).** Encrypted C2 (T1573.002) and cloud exfil (T1537,
T1567.002) over TLS look like **normal TLS to that provider**: the only cleartext discriminator is the
SNI, and benign traffic to the same provider carries the same SNI. All modes share one self-signed lab
cert, so the cert is **not** a clean discriminator (a real benign TLS to www.example.com would be
CA-signed). Writers decide whether a rule is warranted; the traces are representative attack flows.

## Lab g3-faketls — TLS impersonation (reimplementation; shell inert)

**Runs:** attack = raw-socket FakeTLS server+client reproducing the wire bytes of
**raykaryshyn/FakeTLS** (`server.go`/`client.c` @a8895ce19251b648d2e215c9b960f34e03f7be2a); benign = a real TLS 1.2 session.
tcp port 443. The C2 shell is INERT — the client sends a fixed string (`id`, `hostname`) and the server
replies `INERT-LAB: command not executed`; **no command is executed**.

| mode | technique | tshark-confirmed markers (frame #) |
|---|---|---|
| attack | T1001.003 Data Obfuscation (protocol impersonation) | **ClientHello f4 byte-faithful to client.c** (record `16 03 01`, fixed 103-byte ext template, glibc-chosen SNI from client.c's 14-name list e.g. `www.microsoft.com`); **key_share pubkey = interleave(client_random, session_id)** — all three come from one glibc `rand()` sequence seeded `srand(time(0))`, as client.c (lines 61/77); **ServerHello f6 random-filled** random/session_id/key_share (server.go `rand.Read`); fake handshake records EE 0x17 f10 / CERT 0x343 f12 / CV 0x119 f14 / FIN 0x45 f16; client CCS + fake Finished (69 glibc bytes) f18; RC4-framed inert shell `17 03 03` (`tls.record.opaque_type==23`) f20,22,24,25; RC4 key `79e10a5d877d9ff75d122e1165ace325` |
| benign | — (baseline) | real TLS 1.2 ClientHello SNI `www.example.com` + cleartext Certificate |

tshark dissects the attack as TLS 1.3, but the handshake is cosmetic: random-filled fields (per
server.go `rand.Read`) with no real key agreement, and "application data" that is RC4, not AES-GCM —
the T1001.003 signal.

> **Correction (2026-12-06):** an earlier build filled the ServerHello random/session_id/key_share and
> the fixed-length records with zeros and claimed "all-zero random is the FakeTLS tell". That was wrong:
> raykaryshyn/FakeTLS `server.go` @a8895ce fills those with `rand.Read` (random). The server side now uses
> `os.urandom` for the same fields/lengths.
>
> **Correction 2 (2026-12-06):** the client `ClientHello` was also not byte-faithful to `client.c` @a8895ce
> (`craft_cli_hel`, lines 17-114). It is now rebuilt from client.c's fixed 103-byte extension template
> (`ext_oth_p1[0:103]`), the same field order/lengths, an SNI drawn from client.c's 14-name list (lines 18-25),
> and a Python reimplementation of glibc `rand()`/`srand()` (verified byte-identical to libc on the build host)
> seeded with `int(time.time())` exactly where client.c calls `srand(time(0))` (lines 26/61/77/181). As a result
> the x25519 key_share pubkey (`ext_oth_p2`, line 63) equals `interleave(client_random, session_id)` byte for
> byte (tshark-confirmed on f4), reproducing the relationship client.c produces; the 69-byte fake Finished is
> glibc-filled too. Server side kept as random-filled; shell still inert; no vendored source.
>
> attack.pcap sha256 history: v1 (all-zero, wrong) `aa1458ef9222dad5ab8f236afcc5375597702ab58f1c6e3005de2f0f654f458d`
> → v2 (server random-filled) `082c3853bb55fe6ef2f265336166ca9bdb4fd512884101dc8178adf1f724b0e2`
> → v3 (client byte-faithful, current) `b88e47d059ed7b6b59c9a18b71fb7c5db849b5d24ef9b310ce9991f004c550ce`.

## Lab g3-xmrig-stratum — cryptomining Stratum vs generic JSON-RPC (reimplementation)

**Runs:** victim `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` line-delimited JSON-RPC/Stratum stub pool on tcp 3333 (mines nothing);
generator reproduces **XMRig** Stratum messages from `xmrig/xmrig` `src/base/net/stratum/Client.cpp`
@05dd6dcc406799ba21914c2384f51cb2d59b45ce (agent string `createUserAgent()` Platform.cpp @0da05979).

| mode | technique | tshark-confirmed markers (frame #) |
|---|---|---|
| attack | T1496 Resource Hijacking | Stratum `login` with agent `XMRig/6.21.0 (Linux x86_64) libuv/1.44.2 ...` f4; share `submit` (nonce 8-hex, result 64-hex) f8,11; `keepalived` f14 |
| benign | — (baseline) | generic JSON-RPC `ping`/`status`/`get_info`/`version` on the same port; no mining markers |

---

## What is real vs reimplementation vs crafted

- **reimplementation (10 attack modes):** all attack traces. Each emits the documented default wire bytes
  of a real tool (Caldera Sandcat, Metasploit reverse_http/https, Covenant Grunt, regsvr32 scriptlet,
  FakeTLS, XMRig), taken from the cited public source at a pinned commit, with any payload/shell made
  inert. No attack-tool binary is run; no third-party source is vendored (URL + commit recorded only).
- **real (4 benign modes):** normal real-protocol traffic (HTTP browsing, real TLS 1.2, generic JSON-RPC)
  from stdlib clients/servers — the same-protocol benign baseline.
- **crafted:** none.

## Upstream sources (cited for every reproduced marker)

- T1041  Caldera Sandcat: https://github.com/mitre/sandcat/blob/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/contact/api.go
- T1665  Metasploit URI checksum: https://github.com/rapid7/metasploit-framework/blob/e5ae2aa5121bcc419b131c3ed38cdbe8a6de7764/lib/rex/payloads/meterpreter/uri_checksum.rb
- T1104  Covenant DefaultHttpProfile: https://github.com/cobbr/Covenant/blob/15b1fad37f29affb75c4652566d0123c20d5afd9/Covenant/Data/Profiles/DefaultHttpProfile.yaml
- T1573.002 Metasploit reverse_https: https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/handler/reverse_https.rb
- T1001.003 FakeTLS: https://github.com/raykaryshyn/FakeTLS/blob/a8895ce19251b648d2e215c9b960f34e03f7be2a/server.go
- T1496  XMRig Stratum: https://github.com/xmrig/xmrig/blob/05dd6dcc406799ba21914c2384f51cb2d59b45ce/src/base/net/stratum/Client.cpp
- T1218.010 Regsvr32: https://lolbas-project.github.io/lolbas/Binaries/Regsvr32/

## Could not be produced / limitations

- **T1573.002 / T1537 / T1567.002** — no plausible *distinct* wire signal beyond SNI (encrypted C2 and
  cloud exfil are indistinguishable from benign TLS to the same host). Representative attack flows are
  provided; the cleartext discriminator is SNI (and, in this lab only, a self-signed cert shared by all modes).
- **T1218.010** — reproduced as the cleartext-HTTP `.sct` fetch (markers visible); the dataset's TLS
  variant would expose only SNI. Both variants documented above.
- **T1104 (RDP)** / **T1573.002 cert heuristics** — the Covenant *response*-side markers (Server:
  Microsoft-IIS/7.5, Hello World body) are not reproduced (static nginx victim); only the request-side
  markers are. The dataset's RDP element of T1104 is not reproduced — this lab reproduces the HTTP
  multi-stage (Covenant) element only.
- No live payloads, shellcode, real credentials or real malware anywhere (lab rule).

## Reproduce

```bash
# on the DGX
export CYBERLAB_DIR=~/experiments/attack-us26-b2/cyberlab
S=$CYBERLAB_DIR/skills/cyberlab/scripts
cd ~/experiments/attack-us26-b3/labs/G3/<lab>
$S/cyberlab check <lab>
$S/cyberlab run <lab> <mode>         # writes out/<mode>.pcap (+ provenance, verify)
$S/cyberlab profile <lab> --set rule-test
```
Trace files here reproduce as *equivalent* captures (timing varies); markers and counts are fixed by
each lab's `expect.json`.
