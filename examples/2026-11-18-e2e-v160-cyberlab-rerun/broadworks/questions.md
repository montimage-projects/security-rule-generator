# Open questions (unattended run) — recommended answers applied

## Q1 (Step 3) SOAP branch: which operation names?
Research (spec R21 §9.1 WSDL) shows two operations: `processOCIMessage` and `processMessage`.
**Recommended / applied:** accept both. Cheap, and `processMessage` alone would be a trivial evasion of the
user's `processOCIMessage` branch.

## Q2 (Step 3) SOAP branch: literal `!DOCTYPE` or decoded match?
A literal `!DOCTYPE` search misses `&lt;&#x21;DOCTYPE` / split-CDATA obfuscation (A16/A17) and false-positives on
a benign OCI value that contains the text `<!DOCTYPE` (on the wire `&amp;lt;!DOCTYPE`, B4b).
**Recommended / applied:** keep the user's literal `!DOCTYPE` match (standing decision) and ADD a decoded match:
decode one level of XML escaping after the operation name (predefined entities and numeric char refs outside
CDATA; CDATA markers dropped) and search for `<!DOCTYPE`. This adds A16/A17. B4b stays an expected false positive
of the literal branch, reported under Uncertainty (dropping the literal branch would narrow the user's decision).

## Q3 (Step 3) Encodings on the OCI-P port beyond ASCII/UTF-16?
XML 1.0 Appendix F also autodetects UCS-4 and EBCDIC; whether BroadWorks accepts them is unknown.
**Recommended / applied:** also match `<!DOCTYPE` in UCS-4 LE/BE and EBCDIC (cp037/cp1047, cp500). Zero
false-positive cost (9-char exact byte patterns on the OCI port only).

## Q4 (Step 3) Port override format
**Recommended / applied:** env var `MMT_SEC_BROADWORKS_OCI_PORTS`, comma-separated list (e.g. `2208,2220,2221`),
default `2208`, read once in `on_load()` (rule 96 pattern).

## Q5 (Step 7) Benign pcap in check/?
`add_check.sh` refuses to register a pcap on which the rule raises 0 alerts ("nothing to register"), and an
unregistered pcap in `check/pcap/` would make the harness fail.
**Recommended / applied:** keep only the attack pcap in `check/pcap/`; the benign trace stays reproducible
from the lab (`cyberlab run check/lab/232.broadworks_oci_xxe benign`, provenance + sha256 in
`out/benign.provenance.json`). The benign check is recorded in the report with its command and counts.
