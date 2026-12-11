# ATT&CK NetworkEnterprise-US26 batch 3 — Group G2 labs: email and web delivery (SMTP + HTTP)

Lab builder G2. These are isolated cyberlab labs that produce **real-protocol attack and benign
traffic** over SMTP and HTTP for the batch-3 detection-rule writers (Snort 3, Suricata 7,
mmt-security). No detection rules are written here. Defensive IDS research only.

- Host: DGX (Ubuntu 24.04 arm64, Docker 29.2.1). Everything is named `attack-us26-b3-g2`.
- Isolation: each lab is one internal Docker bridge (`internal: true`,
  `com.docker.network.bridge.inhibit_ipv4: "true"`), **no egress, no published ports**, a tcpdump
  capture sidecar in the victim's network namespace. TEST-NET-2 subnet (RFC 5737) for group G2:
  `198.51.100.0/27` (smtp `/28` at `.0`, http `/28` at `.16`).
- Base image: `debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc`
  (digest-pinned, multi-arch/arm64), reused for every victim and generator image.
- Tools image for marker confirmation: `cyberlab/tools:local@sha256:38d34b50f18b` (TShark 4.2.5).
- Trace format: one lab-capture pcap per mode (`out/<mode>.pcap`, copied to
  `~/experiments/attack-us26-b3/traces/<lab>/<mode>.pcap`). Rule-test capture profiles
  (`checksum-bad`, `pcapng`) are in `traces/<lab>/profiles/` on the DGX. Each trace carries
  `<mode>.provenance.json` and `<mode>.verify.json` (cyberlab also writes one aggregate
  `verify.json` per lab; the per-mode files are the single-trace slice of it). All traces are
  world-readable (Suricata uid 998) and < 1 MB.
- Every artifact in the labs is **inert**: executables are an `MZ` header followed by text and no
  code; the web shell never executes a command (it echoes one fixed string); attachments have no
  macros; no real credentials, shellcode or malware.

## Built images (on the DGX; small, kept for reproduction)

| Image | Digest |
|---|---|
| cyberlab-attack-us26-b3-g2-smtp-victim | sha256:cbef52f6dc3c… (Postfix 3.7.11) |
| cyberlab-attack-us26-b3-g2-smtp-generator | sha256:765516cbb340… (swaks 20201014.0 + python3) |
| cyberlab-attack-us26-b3-g2-http-victim | sha256:73e7e4c090bf… (Apache 2.4.71) |
| cyberlab-attack-us26-b3-g2-http-generator | sha256:e5626f6797d8… (curl 7.88.1) |

Tool-version note: the dataset era is 2024-01..2026-05. Postfix 3.7.11, Apache 2.4.71 and
curl 7.88.1 (all Debian 12) fall in or near that window. swaks is shipped as the Debian 12
package (20201014.0, pre-era); swaks' on-wire output is **plain SMTP**, which is identical across
swaks versions, so the version does not change the captured bytes. Recorded for transparency.

---

## Lab 1 — smtp-delivery (real Postfix server + swaks/python client)

Victim: Postfix 3.7.11 on `mail.lab.test` (198.51.100.10), domain `lab.test`, throwaway mailboxes
`alice`,`bob`,`hr`; unknown recipients rejected at RCPT (`smtpd_reject_unlisted_recipient=yes`).
Generator: swaks (real tool) + a python recipient-enumerator (198.51.100.11). Capture: `tcp port 25`.
Run: `cyberlab run smtp-delivery <mode>`.

| Mode | Technique / capture | Kind | tshark-confirmed markers (frame #) |
|---|---|---|---|
| internal-phish | T1534 Internal_Spear-phishing-SMTP | real (swaks) | `smtp.req.command=="DATA"`; server `250`; credential-harvest URL `http://…/owa/login` in the DATA body (frame 15). mallory@lab.test → alice@lab.test. |
| phish-attachment | T1566.001 Phishing-SMTP | real (swaks) | MIME attachment filename `invoice-884213.docm` and type `…macroEnabled.12` (frame 15); server `250`. Attachment is an inert stand-in (no VBA). |
| email-enum | T1589.002 Gather_Victim_Identity_Information-SMTP | reimplementation | 10 `RCPT TO` probes (frames 13,22,31,40,49,58,67,76,85,94); 5×`550` unknown (admin/john/dave/mallory/sales) vs 5×`250` valid (alice/bob/hr/root/postmaster); **no DATA**. Reimplements theHarvester / bulk-email-verifier SMTP verify. |
| email-bomb | T1667 Email_Bombing-TCP | real (swaks) | 100 `MAIL FROM`/`DATA` transactions to one recipient in ~4.5 s (MAIL frames 9 … 2089). |
| benign-mail | SMTP benign | real (swaks) | one ordinary internal message alice→bob, single `RCPT`, `DATA` (frame 13), `250`; no link, no attachment. |

## Lab 2 — http-delivery (real Apache server + curl client)

Victim: Apache 2.4.71 on `web` (198.51.100.20) serving the delivery content and an inert CGI web
shell. Generator: curl 7.88.1 (198.51.100.21). Capture: `tcp port 80`.
Run: `cyberlab run http-delivery <mode>`.

| Mode | Technique / capture | Kind | tshark-confirmed markers (frame #) |
|---|---|---|---|
| driveby-html-compiler | T1189 Drive-by_Compromise-HTTP1 (HTML Exploit I) | reimplementation | `GET /update.hta`; response `Content-Type: application/hta` (frame 16) carrying `hta:application` and `CreateObject("WScript.Shell")` (frame 16). IE-like User-Agent. |
| driveby-exe-download | T1189 Drive-by_Compromise-HTTP2 (HTML Exploit II) | reimplementation | `GET /payload.exe`; response `Content-Type: application/x-msdownload`, len 67, body starts `MZ` (frame 16). Inert stub. |
| webshell | T1505.003 Server_Software_Component-HTTP (Web Shell) | reimplementation | `GET …/shell.cgi?cmd=id` (frame 4), `?cmd=whoami` (14), `POST …cmd=…` (24); response fixed string `uid=0(root) …` (frames 6,16). Inert CGI, never executes. |
| phish-link-download | T1566.002 Phishing (Spearphishing Link) | reimplementation | `GET /login/` cloned portal (frame 4) then `GET /invoice.pdf.exe` double-extension inert payload (frame 14). |
| benign-browse | HTTP benign | real (curl) | ordinary browsing `GET /` (4), `/index.html` (14), `/style.css` (24); no `.exe`, HTA or `cmd=`. |

---

## Real vs reimplementation vs crafted, and upstream sources

- **real**: produced by a real open-source tool over the real protocol. Postfix + swaks SMTP
  transactions (internal-phish, phish-attachment, email-bomb, benign-mail) and Apache + curl HTTP
  browsing (benign-browse). The dataset's own T1534 tools (MailEnabler/Thunderbird) are Windows GUI
  mail clients; swaks produces the equivalent SMTP wire. The attachment/link content is inert.
- **reimplementation** (documented-behaviour, no third-party source vendored):
  - **email-enum (T1589.002)** — SMTP `RCPT TO` recipient enumeration, the technique used by
    theHarvester and bulk email verifiers. Upstream behaviour:
    theHarvester <https://github.com/laramies/theHarvester>. No source copied; the `250`/`550`
    oracle is produced by the real Postfix server.
  - **driveby-html-compiler / driveby-exe-download (T1189)** — HTA (HTML Application) drive-by and
    executable-download delivery. The dataset tool is **Shadyantra**
    (<https://github.com/MrSqar-Ye/Shadyantra>, an HTA/HTML payload builder). Shadyantra's exact
    output is not a stable pinnable artifact, so the lab reproduces the **documented HTA
    drive-by markers** (the `hta:application` element and a `WScript.Shell` object, served as
    `application/hta`) and a plain executable download — see MITRE T1218.005 (Mshta/HTA)
    <https://attack.mitre.org/techniques/T1218/005/> and T1189
    <https://attack.mitre.org/techniques/T1189/>. The delivered `.exe` is an inert `MZ` stub.
  - **webshell (T1505.003)** — the dataset tool is Metasploit. The lab reproduces the generic
    command-web-shell wire pattern (a `cmd=` parameter in the request, a shell-output response),
    the shape of Metasploit's `exploit/multi/script/web_delivery` and `php/cmd`-style shells —
    Metasploit Framework <https://github.com/rapid7/metasploit-framework>
    (`modules/exploits/multi/script/web_delivery.rb`). The CGI is inert and echoes one fixed string.
  - **phish-link-download (T1566.002)** — the dataset tools are SEToolkit + Metasploit. The lab
    reproduces the site-clone + payload-download chain (cloned login page, then a double-extension
    `invoice.pdf.exe` download) — SEToolkit <https://github.com/trustedsec/social-engineer-toolkit>.
    The payload is an inert `MZ` stub.
  No attack-tool source is vendored into the repo; only the upstream URLs above are recorded.
- **crafted**: none. Every trace is a live capture from a running lab.

## What could not be produced / caveats

- **T1566.002 protocol** is unlisted (`-`) in the dataset metadata; the network-observable signal
  of a spearphishing link is the **HTTP fetch** of the linked payload, so it is modelled in the HTTP
  lab. The email that carries the link is already covered by the SMTP lab's phishing modes.
- **email-enum** returns 5 valid recipients because Postfix treats `root` and `postmaster` as valid
  local recipients (standard aliases) in addition to `alice`/`bob`/`hr`; the 5 unknown names give
  the `550` enumeration oracle. This is real server behaviour, not a lab artifact.
- Drive-by/web-shell markers are **documented-behaviour reimplementations**, not byte-for-byte
  copies of a specific tool commit (the Windows/C2 tools cannot be run safely or reproducibly in an
  isolated Linux lab). Rule writers should treat the markers as representative, not tool-exact.

## Reproduce

```bash
. ~/experiments/attack-us26-b3/bin/env.sh
S=$CYBERLAB_DIR/skills/cyberlab/scripts
cd ~/experiments/attack-us26-b3/labs/G2
$S/cyberlab run smtp-delivery <mode>     # internal-phish phish-attachment email-enum email-bomb benign-mail
$S/cyberlab run http-delivery <mode>     # driveby-html-compiler driveby-exe-download webshell phish-link-download benign-browse
$S/cyberlab verify  <lab>
$S/cyberlab profile <lab> --set rule-test
```

Traces and their SHA256 are in `traces/` here (`SHA256SUMS`) and in
`~/experiments/attack-us26-b3/traces/G2-MANIFEST.tsv` on the DGX (with the capture profiles).
