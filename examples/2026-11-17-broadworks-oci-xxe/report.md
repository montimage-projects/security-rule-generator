# Rule 232 — Cisco BroadWorks OCI-P XXE (CVE-2026-20320, Operation Snowball): PARTIAL — `rules/232.broadworks_oci_xxe.xml`

Detects XXE attempts against the BroadWorks OCI-P provisioning interface: any DTD/`<!DOCTYPE` in a client message to TCP 2208 (ASCII or UTF-16) or in an OCI-over-SOAP `processOCIMessage` body. 1 alert on each of 7 crafted attack variants, 0 alerts on 5 benign pcaps. Status is PARTIAL because the rule is a payload-scan workaround (MMT-DPI has no OCI-P dissector, accepted by the user) and every attack pcap is crafted.

## How the attack works and how the rule detects it
Cisco BroadWorks accepts provisioning commands as XML documents (`<BroadsoftDocument protocol="OCI">`) over OCI-P, TCP 2208. Its XML parser resolves external entities by default, so an unauthenticated client can send a message with a `<!DOCTYPE>` that declares an external entity or DTD and make the server read local files or call out to an attacker URL (blind/out-of-band XXE). In Operation Snowball, a jailbroken AI agent used this against an XSP 23.0.1.1075 on port 2208 to steal the server's identity private key and SSL credentials before pivoting into 13 hosted organisations. Legitimate OCI-P messages carry no DTD (assumption), so the rule alerts on any `<!DOCTYPE` in a client message to the OCI-P port, which also catches `SYSTEM` hidden behind character references. For OCI over SOAP, where the OCI document is HTML-escaped, it alerts when `!DOCTYPE` follows the `processOCIMessage` element in the same segment. The rule is single-packet (`THEN`, delay 0): event 1 is the payload check (`em_oci_xxe(tcp.p_payload, tcp.payload_len, tcp.dest_port)`), and event 2 `ip.src != ip.dst` adds the IP pair to the alert. The port comes from `MMT_SEC_OCIP_PORT` (default 2208).

## How the attack works and how the rule detects it (added on 2026-11-27, after the run)

_Added for [#62](https://github.com/montimage-projects/security-rule-generator/issues/62), after the run: written from the rule files and this report, with sources limited to those already recorded in the repository. Each rule file gained a matching `Attack:` / `Signal:` / `Sources:` header comment; no rule logic changed._

### Rule 232 — Cisco BroadWorks OCI-P XML external entity attempt (CVE-2026-20320)

**Attack.** Cisco BroadWorks takes provisioning commands as XML documents (`<BroadsoftDocument protocol="OCI">`) over OCI-P on TCP 2208, and its OCI XML parser resolves external entities by default (CVE-2026-20320). An unauthenticated client sends a message whose `<!DOCTYPE>` declares an external entity, a parameter entity or an external DTD; the server fetches or reads it while parsing, which leaks local files, out of band (blind XXE). In "Operation Snowball", an AI agent used a crafted OCI request to an XSP on port 2208 to steal the server's private keys from a European telecom provider.

**Signal.** TCP payload, client to server: a message to the OCI-P port (2208, or `MMT_SEC_OCIP_PORT`) that holds `<!DOCTYPE` in ASCII/UTF-8 or UTF-16LE/BE; or, on any port, an OCI-over-SOAP request where `!DOCTYPE` follows `processOCIMessage` in the same segment (the OCI document is HTML-escaped inside the SOAP body). There is no count or window: one message is the attack. It is distinctive because OCI-P is generated from an XML schema and legitimate OCI-P messages carry no DTD (assumed, not stated by any source), so any DOCTYPE is treated as the attack, including forms that hide `SYSTEM` behind character references.

**Rule logic.** A single-packet `THEN` property with delay 0. Event 1 is `em_oci_xxe(tcp.p_payload, tcp.payload_len, tcp.dest_port) == 1`: when the destination port is the OCI-P port it searches the bounded payload for `<!DOCTYPE` as bytes and as UTF-16LE and UTF-16BE; on any other port it looks for `processOCIMessage` and then a literal `!DOCTYPE` after it. Event 2 (`ip.src != ip.dst`) adds the IP pair to the alert. The port comes from `MMT_SEC_OCIP_PORT`, read when the rule loads; the SOAP branch does not check direction.

**Look-alikes.** Normal OCI-P sessions (authentication, login, UserGet and their replies) and normal OCI-over-SOAP calls gave 0 alerts, as did an HTML page with `<!DOCTYPE … PUBLIC` that mentions processOCIMessage and a DOCTYPE sent by the server from port 2208. Possible false positives, not tested: a non-BroadWorks XML service on 2208 that sends DTDs, or a SOAP request that legitimately embeds a DTD after `processOCIMessage`.

**Evasions.** Missed in the tests: `<!DOCTYPE` split across two TCP segments (V7, 0 alerts). Documented misses, not tested: TLS OCI-P on 2209 and HTTPS SOAP; OCI-P on another port unless `MMT_SEC_OCIP_PORT` is set; `processOCIMessage` and `!DOCTYPE` in different segments; an entity-encoded `!` (`&#33;DOCTYPE`) in the SOAP body; other encodings such as UTF-32 or EBCDIC; a lower-case `<!doctype`.

**Sources.**
- Attack: https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-bworks-xxe-uwUd7CEt — Cisco advisory: unauthenticated blind XXE through a crafted XML message to the OCI-P service.
- Attack: https://malbearlabs.com/posts/operation-snowball-inside-an-autonomous-ai-intrusion-campaign — Operation Snowball: crafted OCI request to an XSP on TCP 2208 used to steal private keys.
- Detection: https://kyberkit.com/en/articles/cisco-broadworks-xxe-exploited-cve-2026-20320 — advises hunting for unusual inbound XML messages to the OCI-P interface (port 2208) and outbound connections from the BroadWorks server.

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json
- CVE: CVE-2026-20320 https://www.cve.org/CVERecord?id=CVE-2026-20320 — OCI XML parser in Cisco BroadWorks allows external entity resolution, letting a remote attacker read sensitive files


## Checks
| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| DPI declared | `dpi_lookup.py check tcp.dest_port tcp.p_payload tcp.payload_len ip.src ip.dst http.uri http.method` | 7/7 found | PASS |
| DPI extracted | `probe_attrs.sh attack_v2_oob_param.pcap tcp.dest_port tcp.p_payload tcp.payload_len` | dest_port 8, p_payload 2 (DOCTYPE visible), payload_len 8; no OCI-P protocol attributes exist | PASS (WORKAROUND) |
| Compile (-Werror) + lint | `test_rule.sh ... --valgrind` | `PASS compile 232.so built with -Werror`, `PASS lint` | PASS |
| Runtime | `test_rule.sh ... --valgrind` (valgrind `--error-exitcode=99`) | exit 0 on all 12 pcaps | PASS |
| Detection V1 external general entity `file://` | `attack_v1_file_entity.pcap` (crafted) | 1 alert | PASS |
| Detection V2 OOB parameter entity (registered check pcap) | `attack_v2_oob_param.pcap` (crafted) | 1 alert | PASS |
| Detection V3 external DTD subset, no `<!ENTITY` | `attack_v3_ext_dtd.pcap` (crafted) | 1 alert | PASS |
| Detection V4 `PUBLIC` + tabs/newlines | `attack_v4_public_ws.pcap` (crafted) | 1 alert | PASS |
| Detection V4b `&#x53;YSTEM` char-ref obfuscation | `attack_v4b_charref.pcap` (crafted) | 1 alert | PASS |
| Detection V5 OCI over SOAP (HTTP/80, escaped) | `attack_v5_soap.pcap` (crafted) | 1 alert | PASS |
| Detection V6 UTF-16LE + BOM | `attack_v6_utf16.pcap` (crafted) | 1 alert | PASS |
| Detection V7 `<!DOC`/`TYPE` split across 2 TCP segments | `test_rule.sh --attack attack_v7_split.pcap --valgrind` | 0 alerts | FAIL (documented limit, needs DPI reassembly) |
| Port override `MMT_SEC_OCIP_PORT` | `MMT_SEC_OCIP_PORT=9999 test_rule.sh` on V2 at 2208 / V2 rewritten to 9999; and V2@9999 without the env var | 0 / 1 / 0 alerts; log `INFO_SEC: Rule 232: set MMT_SEC_OCIP_PORT=9999` | PASS |
| False positives, same protocol | `benign_ocip.pcap` (Authentication/Login/UserGet + replies), `benign_soap.pcap` | 0, 0 | PASS |
| False positives, FP stress | `benign_html_doctype.pcap` (HTML `<!DOCTYPE … PUBLIC` page mentioning processOCIMessage; server→client DOCTYPE from port 2208) | 0 | PASS |
| False positives, repo HTTP | `check/pcap/http_1flow_p30.pcap`, `check/pcap/http_mal.pcap` (repo; contain no DOCTYPE) | 0, 0 | PASS (weak: no DOCTYPE inside) |
| Regression | `regression.sh` before/after, `comm -13` | after: 1 failing of 37 (`19.SQLI 13`, in baseline); 0 new failures; rule 232 fires on no existing check pcap | PASS |
| `check/` registration | `add_check.sh --id 232 --pcap …attack_v2_oob_param.pcap --name 232.broadworks_oci_xxe` | `make _check.232.broadworks_oci_xxe => OK` | PASS |
| Step 6 iterations | `test_rule.sh` | 2/5 (2nd added the FP-stress pcap; last with `--valgrind`) | — |

## Artifacts
- Rule: `rules/232.broadworks_oci_xxe.xml`
- Test: `check/pcap/232.broadworks_oci_xxe.pcap` (SHA-256 `a4b1b05ee88ffb80d2e9bd07ec348fe813d6eb469a7f3487a3ced3ea8ecb8560`), `check/expect/232.broadworks_oci_xxe.csv`
- Lab: `check/lab/232.broadworks_oci_xxe/gen_pcaps.py` + `pcaps/` (7 attack and 3 benign variants)
- DPI request: `docs/dpi-requests/232.broadworks_oci_xxe.md` (OCI-P dissector: `ocip.has_dtd`, `ocip.dtd`, `ocip.command_type`, `ocip.session_id`, with TCP reassembly); issue NOT FILED (brief: `Issue: no`)
- PR: not opened (brief: `PR: no`)
- Sandbox: `$WORK/mmt-security` (clone of Montimage/mmt-security main a78a4fd), built and tested in Docker `mmt-rulegen-dev:local` (FROM `mmt/mmt-security:e2e-probe18`, MMT-DPI 1.10.2)

## Sources
- CVE-2026-20320 / Cisco advisory cisco-sa-bworks-xxe-uwUd7CEt (via `fetch_intel.py`): https://www.cve.org/CVERecord?id=CVE-2026-20320
- Malbear Labs, "Operation Snowball: Inside an Autonomous AI Intrusion Campaign" (2026-11-08): https://malbearlabs.com/posts/operation-snowball-inside-an-autonomous-ai-intrusion-campaign
- Kyberkit (KEV 2026-11-10, due 2026-11-24; OCS/OCIOverSoap affected): https://kyberkit.com/en/articles/cisco-broadworks-xxe-exploited-cve-2026-20320
- OCI-P wire format: https://github.com/lukebeer/broadworks-ocip (`Builder/Builder.php`, `Client/Transport/TCPTransport.php`)
- Pcaps: all **crafted** by `check/lab/232.broadworks_oci_xxe/gen_pcaps.py` (Scapy, RFC 5737 addresses; no public PoC or capture exists, as Cisco and Malbear withhold payloads), except the `repo` pcaps `check/pcap/http_1flow_p30.pcap` and `check/pcap/http_mal.pcap`.

## Limits and assumptions
- ASSUMED: legitimate OCI-P never carries a DTD. No source states it; the broadworks-ocip client emits none. If a deployment's client sends DTDs, the rule alerts on every such message.
- Crafted traffic only: payload shapes follow the CVE description and the OCI-P client source, not a captured exploit. The real Snowball payload is unpublished.
- Missed: `<!DOCTYPE` split across TCP segments (V7: 0 alerts); for SOAP, `processOCIMessage` and `!DOCTYPE` in different segments; TLS OCI-P (2209) and HTTPS SOAP without decryption; OCI-P on a non-default port unless `MMT_SEC_OCIP_PORT` is set; entity-encoded `!` (`&#33;DOCTYPE`) in the SOAP body; other encodings (UTF-32, EBCDIC).
- Possible FPs: a non-BroadWorks XML service on 2208 that sends DOCTYPEs; a SOAP request that legitimately embeds a DTD after `processOCIMessage`.
- Only the initial-access XXE is covered. The OOB callback, Sliver/chisel C2, webshells and published IOCs (e.g. `api.tablacysexplorer[.]com`, `146.70.53[.]182`) are out of scope.
- Rule id 231 was chosen because 230 is used by the unmerged Danfoss experiment rule; it was renumbered to 232 on 2026-11-19 because 231 is now the OCPP 1.6-J charging-limit rule (Montimage/mmt-security PR #25).
- Without human eval-viewer answers, understanding is unconfirmed.

## Decision
No approval needed. Optional: review `docs/dpi-requests/232.broadworks_oci_xxe.md` and decide whether to file it on montimage-projects/mmt-dpi, and whether to open a PR to Montimage/mmt-security.
