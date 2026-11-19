# 2026-11-17 — Cisco BroadWorks OCI-P XXE (CVE-2026-20320, Operation Snowball)

> Renumbered 2026-11-19: this rule was id 231 when the experiment ran; it is now 232 because 231 is used by the OCPP 1.6-J charging-limit rule (Montimage/mmt-security PR #25). Logs and directory names keep the original id.

**Result: PARTIAL** (payload-scan workaround accepted by the user; MMT-DPI has no OCI-P dissector; crafted pcaps only)

Rule `232.broadworks_oci_xxe.xml` detects XXE attempts against the Cisco BroadWorks OCI-P provisioning
interface: any `<!DOCTYPE` (ASCII or UTF-16) in a client message to TCP 2208 (`MMT_SEC_OCIP_PORT`), or an
escaped `!DOCTYPE` after `processOCIMessage` in an OCI-over-SOAP request. CVE-2026-20320 was the initial access
of Operation Snowball (Malbear Labs, 8 Nov 2026), in which a jailbroken AI agent spent 2+ weeks inside a European
telecom and 13 hosted organisations. It has been in CISA KEV since 10 Nov 2026 (federal due date 24 Nov 2026).

| Field | Value |
|---|---|
| Rule id | 232 (originally 231, chosen because 230 is used by the Danfoss bundle; renumbered because 231 is now the OCPP 1.6-J charging-limit rule) |
| Rule type | ATTACK, single packet |
| Protocol | OCI-P over TCP 2208 (cleartext); OCI over SOAP/HTTP |
| MMT-DPI | 1.10.2 (header v1.7.10) |
| Test result | `test_rule.sh` `RESULT PASS`, last run with `--valgrind`; 2/5 iterations |
| Detection | 1 alert on each of 7 attack variants; 0 on 5 benign pcaps |
| Known miss | `<!DOCTYPE` split across TCP segments (`attack_v7_split.pcap`: 0 alerts) |
| `check/` harness | `make _check.232.broadworks_oci_xxe => OK` |
| Regression | Only pre-existing `19.SQLI` (rule 13); no new failures |
| Evidence pcap SHA-256 | `a4b1b05ee88ffb80d2e9bd07ec348fe813d6eb469a7f3487a3ced3ea8ecb8560` |

## Files

| Path | Contents |
|---|---|
| `rules/232.broadworks_oci_xxe.xml` | The rule |
| `check/pcap/232.broadworks_oci_xxe.pcap` | Registered attack pcap (V2 OOB parameter entity) |
| `check/expect/232.broadworks_oci_xxe.csv` | Expected alert line for the harness |
| `lab/gen_pcaps.py`, `lab/pcaps/` | Scapy generator; V1-V7 attack and 3 benign pcaps (goes to `check/lab/232.broadworks_oci_xxe/` in mmt-security) |
| `docs/dpi-requests/232.broadworks_oci_xxe.md` | MMT-DPI request for an OCI-P dissector (not filed) |
| `report.md`, `research.md`, `brief.md` | Full checks, sources, intake |
| `regression-baseline.txt`, `regression-after.txt` | Regression failure summaries |
| `screenshots/` | Session screenshots: attack analysis (`00-…analyze.png`) and rule design (`01-…design.png`) |

## Provenance and limits

- Every attack pcap is **synthetic**. No public PoC or capture exists (Cisco and Malbear Labs withhold the payload).
- ASSUMED: legitimate OCI-P never carries a DTD. A client that sends DTDs would cause false positives.
- The rule does not see TLS OCI-P (2209) or HTTPS SOAP, and it misses a split DOCTYPE. A DPI dissector with reassembly would fix both (see the DPI request).

See `report.md` for the full evidence.
