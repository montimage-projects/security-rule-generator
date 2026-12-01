# Rule 232 — CVE-2026-20320 Cisco BroadWorks OCI XXE (initial access, "Operation Snowball"): PARTIAL — `rules/232.broadworks_oci_xxe.xml`

Detects an unauthenticated XXE request to Cisco BroadWorks OCI: a client OCI-P message on TCP 2208 (port list overridable) carrying a `<!DOCTYPE` (ASCII, UTF-16, UCS-4 or EBCDIC), or an OCI-over-SOAP `processOCIMessage`/`processMessage` request whose OCI argument holds a DOCTYPE. On the lab capture it raised 21 alerts, one for each of 21 attack variants, and 0 on normal OCI-P/SOAP traffic and 5 repo HTTP pcaps. Status is PARTIAL because MMT-DPI has no OCI-P dissector, so the rule relies on an accepted payload-scan WORKAROUND, and the evidence comes from a mock OCI server, not real BroadWorks.

## How the attack works and how the rule detects it
BroadWorks parses every client OCI XML message with a parser that resolves external entities (Cisco advisory cisco-sa-bworks-xxe-uwUd7CEt: "external entity resolution being allowed by default"). An unauthenticated attacker sends an OCI document whose prolog holds a `<!DOCTYPE …>`, typically a parameter entity pointing to an attacker DTD (the "out-of-band blind" form). The server fetches it during parsing, before any login, which leaks local files. OCI-P is defined by an XML schema, not a DTD (spec R21 §3), so the rule treats **any** DOCTYPE in a client message as the attack (ASSUMED: legitimate OCI-P never carries a DTD). This covers forms where `SYSTEM`/`PUBLIC` is hidden behind nested entities and character references (variant A6).

The rule (`THEN`, delay 0, single packet) has two events:
- **Event 1** runs `em_bw_oci_xxe(tcp.p_payload, tcp.payload_len, tcp.dest_port)`. Every scan is bounded by the payload length and is safe with NUL bytes.
  - **Branch A:** dst port is in `MMT_SEC_BROADWORKS_OCI_PORTS` (default `2208`) and the payload holds `<!DOCTYPE` in byte strides 1, 2 or 4 (ASCII/UTF-8/Latin-1, UTF-16LE/BE, UCS-4LE/BE) or in EBCDIC (cp037/1140, cp500/273).
  - **Branch B (any port):** after `processOCIMessage` or `processMessage`, either the literal `!DOCTYPE` (the user's design) or `<!DOCTYPE` after one level of XML unescaping. The unescaping handles entities, numeric char refs and CDATA joins, which catches A16/A17.
- **Event 2** `(ip.src != ip.dst) && (tcp.src_port > 0)` adds the addresses and client port to the alert.

## How the attack works and how the rule detects it (added on 2026-11-27, after the run)

_Added for [#62](https://github.com/montimage-projects/security-rule-generator/issues/62), after the run: written from the rule files and this report, with sources limited to those already recorded in the repository. Each rule file gained a matching `Attack:` / `Signal:` / `Sources:` header comment; no rule logic changed._

### Rule 232 — Cisco BroadWorks OCI XML external entity attempt (CVE-2026-20320, Operation Snowball)

**Attack.** Cisco BroadWorks parses every client OCI XML message with a parser that resolves external entities by default. An unauthenticated attacker sends an OCI document whose prolog holds a `<!DOCTYPE …>`, typically a parameter entity pointing to an attacker DTD; the server fetches it while parsing, before any login, which leaks local files out of band. Operation Snowball used a crafted OCI request to an XSP on TCP 2208 as its initial access into a telecom provider.

**Signal.** TCP payload, client to server, one segment: to an OCI-P port (`MMT_SEC_BROADWORKS_OCI_PORTS`, default 2208) a `<!DOCTYPE` in ASCII/UTF-8/Latin-1, UTF-16LE/BE, UCS-4LE/BE or EBCDIC; or, on any port, an OCI-over-SOAP `processOCIMessage`/`processMessage` request with `!DOCTYPE` after the operation name, literal or XML-escaped. No count or window. It is distinctive because OCI-P is defined by an XML schema, not a DTD (spec R21 §3), so legitimate OCI messages carry no DOCTYPE (assumed for all deployments); any DOCTYPE is treated as the attack, including forms where `SYSTEM`/`PUBLIC` hide behind nested entities and character references.

**Rule logic.** A single-packet `THEN` property with delay 0. Event 1 is `em_bw_oci_xxe(tcp.p_payload, tcp.payload_len, tcp.dest_port) > 0`: branch A, for a listed OCI-P port, searches the bounded payload for `<!DOCTYPE` in byte strides 1, 2 and 4 and in EBCDIC; branch B, on any port, finds `processOCIMessage` or `processMessage` and then either the literal `!DOCTYPE` or `<!DOCTYPE` after undoing one level of XML escaping (entities, numeric references, CDATA joins). Event 2 (`ip.src != ip.dst && tcp.src_port > 0`) adds the addresses and client port to the alert.

**Look-alikes.** Normal OCI-P login and provisioning, multi-command sessions, values containing the words `DOCTYPE SYSTEM ENTITY` or an escaped `&lt;!DOCTYPE`, SOAP calls (escaped, CDATA, `processMessage`), UTF-16 OCI-P, an HTML `<!DOCTYPE html>` response, and five unrelated HTTP traces all gave 0 alerts. A benign SOAP OCI value containing the text `<!DOCTYPE` (wire `&amp;lt;!DOCTYPE`) does alert through the literal branch, kept by design (1 alert in the probe). Any other SOAP service with an operation named `processMessage` carrying a DOCTYPE would also alert (not tested).

**Evasions.** Missed in the tests: lower-case `<!doctype`, `<!DOC`/`TYPE` split across two segments, a UTF-16 SOAP envelope, a DTD in the outer SOAP envelope, and XInclude (0 alerts each). Not tested, expected misses: TLS OCI-P on 2209 and HTTPS SOAP, gzip or chunked SOAP bodies split mid-pattern, a SOAP operation name and DOCTYPE in different segments, a numeric reference longer than 11 characters (e.g. `&#x0000000021;`), and OCI-P on ports not in `MMT_SEC_BROADWORKS_OCI_PORTS` (the AS ports 2220/2221 must be added).

**Sources.**
- Attack: https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-bworks-xxe-uwUd7CEt — Cisco advisory: out-of-band blind XXE in the OCI parser, external entity resolution allowed by default, affected AS/PS/XSP/ADP releases.
- Attack: https://malbearlabs.com/posts/operation-snowball-inside-an-autonomous-ai-intrusion-campaign — Operation Snowball: crafted OCI request to an XSP on TCP 2208.
- Detection: https://kyberkit.com/en/articles/cisco-broadworks-xxe-exploited-cve-2026-20320 — advises hunting for unusual inbound XML messages to the OCI-P interface (port 2208) and outbound connections from the BroadWorks server.

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json
- CVE: CVE-2026-20320 https://www.cve.org/CVERecord?id=CVE-2026-20320 — OCI XML parser in Cisco BroadWorks allows external entity resolution, letting a remote attacker read sensitive files


## Checks
| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| DPI declared | `dpi_lookup.py check tcp.p_payload tcp.payload_len tcp.dest_port tcp.tcp_session_payload_up ip.src ip.dst`; `search ocip/soap/xml` | 6/6 found; no OCI-P/SOAP/XML protocol (0 hits) | PASS (WORKAROUND) |
| DPI extracted | `probe_attrs.sh check/lab/232.broadworks_oci_xxe/out/{attack,benign,probe}.pcap …` | `tcp.p_payload` 50/37/18 packets = tshark `tcp.len>0` 50/37/18; `tcp.tcp_session_payload_up` **0** (also 0 on `check/pcap/http_1flow_p30.pcap`) | PASS (p_payload) / GAP (reassembly) |
| Compile (-Werror) + lint | `test_rule.sh --rule rules/232.broadworks_oci_xxe.xml --id 232 …` | built, no warning; lint PASS | PASS |
| Runtime + memory | `test_rule.sh … --valgrind` on the final rule file: 23 attack pcaps (full + 21 variants + FP probe), 23 benign pcaps (lab benign + 11 splits + 6 probes + 5 repo HTTP) | exit 0 on every pcap, no valgrind error; 95 PASS lines, `RESULT PASS` (`$WORK/test-final-valgrind.log`) | PASS |
| Detection — all variants | `check/pcap/232.broadworks_oci_xxe.pcap` (lab capture) | **21 alerts**; committed `check/expect/232.broadworks_oci_xxe.csv` holds `tcp.src_port` 41000–41020 once each (1 per variant connection) | PASS |
| Detection — per variant | `test_rule.sh --attack $WORK/variants/attack/<v>.pcap` ×21 (split by client port) | 1 alert each: A1 SYSTEM, A2 PUBLIC, A3 OOB param entity, A4 external subset, A5 local-DTD, A6 char-ref nested entity, A8 long prolog (DOCTYPE in its own segment), A8b 2nd document in stream, A10/A11 UTF-16 LE/BE+BOM, A12le/be UTF-16 no BOM, A13a/b UCS-4 LE/BE, A13c/d EBCDIC 037/500, A14 SOAP escaped, A15 SOAP CDATA, A16 SOAP char-ref `&lt;&#33;&#x44;OCTYPE` (no literal `!DOCTYPE`: tshark 0), A17 split CDATA (tshark 0), A18 `processMessage` | PASS |
| Port override | `MMT_SEC_BROADWORKS_OCI_PORTS=2208,2220` → P1 (A1 to 2220) and full attack pcap; `=2220` → A1 on 2208 | P1 1 alert; attack 21; benign 0; with `2220` only, A1 on 2208 0 alerts | PASS |
| False positives (same protocol) | lab `benign.pcap` + 11 per-variant splits B1–B6 | 0 alerts each. B1 Auth→LoginRequest14sp4→UserGet/GroupList/Logout, B2 multi-command + GroupAdd, B3 values with `DOCTYPE SYSTEM ENTITY` / `&lt;!DOCTYPE`, B4a/B4b-userget/B4c/B4d SOAP (escaped auth, escaped UserGet, `processMessage`, CDATA), B5 UTF-8/UTF-16LE+BOM/UTF-16BE, B6 HTML `<!DOCTYPE html>` response | PASS |
| False positives (repo HTTP) | `check/pcap/15.nikto.pcap`, `12.uri_invalid.pcap`, `http_1flow_p30.pcap`, `34.35.36.user_agent.pcap`, `30.31.nfs_upload.pcap` (hold `<!DOCTYPE html PUBLIC`) | 0 alerts each | PASS |
| Known FP probe (FP-1) | `$WORK/variants/probe/B4b-soap-value-doctype-text.pcap` (benign SOAP value with the text `<!DOCTYPE`, wire `&amp;lt;!DOCTYPE`) | **1 alert** (literal branch, kept per user decision) | expected FP, documented |
| Known misses | probe pcaps A7 lowercase `<!doctype`, A9 `<!DOC`\|`TYPE` split across 2 segments, A19 UTF-16 SOAP envelope, A20 DTD in outer SOAP envelope, A21 XInclude | 0 alerts each (as documented) | documented, not detected |
| Regression | `regression.sh` vs `$WORK/regression-baseline.txt` (re-run after the final edit: `$WORK/regression-final.txt`) | 36/37 OK; no new failures; pre-existing: `19.SQLI` (rule 13) | PASS |
| `check/` registration | `add_check.sh --id 232 --pcap check/pcap/232.broadworks_oci_xxe.pcap` | 21 lines for rule 232, other rules unchanged, `make _check.232.broadworks_oci_xxe => OK` | PASS |
| cyberlab traces | `cyberlab run <lab> attack|benign|probe`, `cyberlab verify` | each `RESULT PASS`; policy, runtime isolation, teardown PASS; 0 packets dropped | PASS |

Step 6 iterations: 2/5 (iteration 1 failed xmllint because the embedded C contained a literal `]]>`; fixed with `"]]\x3e"`), then the final `--valgrind` run on the shipped file. The final edit changed comments only.

## Artifacts
- Rule: `rules/232.broadworks_oci_xxe.xml`
- Test: `check/pcap/232.broadworks_oci_xxe.pcap` (49 KB), `check/expect/232.broadworks_oci_xxe.csv`
- Lab: `check/lab/232.broadworks_oci_xxe/` (`mission.md`, `expect.json`, `docker-compose.yml`, `server.py`, `client.py`, `out/*.provenance.json`, `out/verify.json`; `out/*.pcap` and `out/*.log` are not for commit)
- DPI request: `docs/dpi-requests/232.broadworks_oci_xxe.md`. It asks for a new `ocip` protocol (`doctype_present`, `doctype`, `encoding`, `command_type`) and enabled `tcp.tcp_session_payload_up`. The draft rule's grammar check passed compile and lint. Issue NOT FILED (`Issue: no`, unattended).
- PR: not opened (`PR: no`, unattended run; status PARTIAL)
- Notes: `$WORK/brief.md`, `research.md`, `design.md`, `questions.md` (Q1–Q5 with applied answers), `test-*.log`, `regression-*.txt`

## Sources
- CVE record https://www.cve.org/CVERecord?id=CVE-2026-20320 (via `fetch_intel.py`, exit 0): CWE-611, CVSS 7.5, "crafted XML message to the … (OCI-P) service"
- Cisco advisory https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-bworks-xxe-uwUd7CEt: "Out-of-Band Blind" XXE; ADP (OCS, OCIOverSoap), AS, PS, XSP < RI.2026.07. v1.2 (2026-11-13) says Cisco has no direct evidence of exploitation.
- CISA KEV feed: dateAdded 2026-11-10, due 2026-11-24
- Malbear Labs, Operation Snowball (2026-11-08): XSP R23.0.1.1075, crafted OCI request to TCP 2208, unauthenticated. The report has **no payload**.
- BroadWorks AS Provisioning Interface Spec R21.0 (third-party mirror, sha256 1708c0ba…): framing §3.2, SOAP §9, ports §12.3.1; open-source clients broadworks_ocip, cwmiller/broadworks-connector
- XXE variants: PortSwigger XXE / blind XXE, OWASP XXE, PayloadsAllTheThings XXE, W3C XML 1.0 (§1.2 no case folding, [28] doctypedecl, Appendix F encodings)
- pcaps, all **lab capture** (cyberlab, lab `check/lab/232.broadworks_oci_xxe/`, images `python:3.12-slim@sha256:5e2bdb1b0d54` (mock victim + client), `cyberlab/tools:local@sha256:b7342aefa7b5` (tcpdump)):
  - attack.pcap = `check/pcap/232.broadworks_oci_xxe.pcap`: 223 frames, sha256 `09398fcb02d9c0550766a016d39408567ac90a926637b0d8f3de0ccc0bb43b88`, `RESULT PASS`
  - benign.pcap: 126 frames, sha256 `f88ed218356129b10779229a350a649d4e3a8c5749c975940e37929df6f48eb1`, `RESULT PASS`
  - probe.pcap: 77 frames, sha256 `748d1f86a837fbc16fbd051b4d7a194bcc3bfbb8b6292deef323d3d4fa5ec1de`, `RESULT PASS`

## Limits and assumptions
- **WORKAROUND (status capped at PARTIAL):** MMT-DPI v1.7.10 header (runtime lib 1.10.2) has no OCI-P or SOAP dissector, so the rule is a length-bounded byte scan of `tcp.p_payload`. The user accepted this in advance.
- **No real BroadWorks and no public PoC.** The victim is a mock OCI server that never parses XML. Variant payloads come from CWE-611/XXE references and the OCI-P spec, not from the Snowball payload, which is unpublished. Whether BroadWorks accepts UTF-16, UCS-4 or EBCDIC documents, and whether Axis decodes A16/A17, is **UNTESTED** against the product.
- **ASSUMED (user):** legitimate OCI-P never carries a DTD. This is supported by spec R21 §3 and by every client library examined, but not proven for every deployment or third-party OSS client.
- **Known misses:**
  - `<!DOCTYPE` split across TCP segments (A9). `tcp.tcp_session_payload_up` is not extracted (count 0); see the DPI request.
  - TLS: OCI-P on 2209 and SOAP over HTTPS.
  - UTF-16 SOAP envelopes (A19, observed 0 alerts).
  - **Not tested, expected misses:** gzip-encoded SOAP bodies, chunked bodies split mid-pattern, and a SOAP request whose operation name and DOCTYPE land in different TCP segments (no trace was generated for these).
  - SOAP decoder: a numeric reference longer than 11 characters before its `;` (for example the zero-padded `&#x0000000021;`) is not decoded, so a padded variant of A16 evades the decoded branch. Not tested.
  - A DTD in the outer SOAP envelope (A20), which targets the SOAP stack rather than this CVE.
  - XInclude (A21, no DOCTYPE).
  - OCI-P on ports not listed in `MMT_SEC_BROADWORKS_OCI_PORTS`. The AS OCI ports 2220/2221 must be added explicitly.
- **Expected false positives:**
  - A benign SOAP OCI request whose data value contains the text `<!DOCTYPE` alerts through the literal `!DOCTYPE` branch (probe FP-1, 1 alert). That branch was kept per the user's design; the decoded branch alone would not alert.
  - Any SOAP service exposing an operation named `processMessage` whose body carries a DOCTYPE.
- **Scope added beyond the user's design**, all widening only and logged in `questions.md`: the `processMessage` operation (Q1), the decoded SOAP match (Q2), UCS-4 and EBCDIC (Q3), and a comma-separated port list (Q4).
- **Detects the attempt only:** the rule cannot tell a patched server (RI.2026.07) from a vulnerable one. The OOB callback and C2 are out of scope.
- One alert per packet that matches. A document sent with several DOCTYPE-bearing segments, or repeated documents, gives several alerts.
- The benign pcap is not in `check/pcap/`: `add_check.sh` refuses a pcap with 0 alerts (Q5). It can be regenerated from the lab.
- Lab authoring: the lab files (`docker-compose.yml`, `server.py`, `client.py`) were written directly from the `port-scan` template's pattern instead of `cyberlab new --from <template>`. `cyberlab check` and `run` still enforced the isolation policy (`RESULT PASS isolation policy`).
- The lab's compose project was named `cyberlab-231-broadworks-oci-xxe`, so its containers lacked the harness's `e2e-broadworks` tag. They were torn down by `cyberlab run`; `cyberlab status` → no resources.
- The cyberlab hand-off rated the traces COMPLETE because every expectation passed. The rule's status still accounts for the mock victim.
- Understanding unconfirmed: unattended run, no human review.

## Decision
No approval needed for this unattended run: no PR or issue was created, as authorised. To ship it:
- Review and commit the rule, `check/` and `docs/dpi-requests/` files, and the lab files, excluding `out/*.pcap` and `out/*.log`.
- Decide whether to file the MMT-DPI request in `docs/dpi-requests/232.broadworks_oci_xxe.md`.
- Confirm the ASSUMED "no DTD in legitimate OCI-P" against production OCI traffic before enabling the rule in a SOC.
