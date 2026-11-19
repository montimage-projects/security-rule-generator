# Brief — CVE-2026-20320 (Cisco BroadWorks OCI XXE, "Operation Snowball")

ID: 232
Short name: broadworks_oci_xxe
PR: no
Issue: no
Mode: unattended (questions → questions.md)

## Attack
- CVE-2026-20320: unauthenticated out-of-band blind XXE (CWE-611) in the Open Client Interface (OCI) XML
  parser of Cisco BroadWorks (AS, PS, XSP, ADP < RI.2026.07). Initial access in "Operation Snowball"
  (Malbear Labs report, 8 Nov 2026). In CISA KEV since 10 Nov 2026 (as stated by the user).

## Scope (user answers)
- Variant/stage: initial-access XXE request only — an XML message sent to the OCI-P service carrying a DOCTYPE
  that declares an external entity (`<!ENTITY ... SYSTEM|PUBLIC ...>`, including parameter entities).
  Out of scope: OOB callback, C2, webshells.
- Protocol/port: OCI-P over raw TCP 2208 (cleartext, used in the campaign); OCI over SOAP/HTTP
  (ADP OCIOverSoap) also affected. TLS OCI-P (2209) not visible without decryption.
- Rule intent: ATTACK.
- Threshold: single matching message; no rate/window.

## Standing design decisions (user)
- Trigger on ANY `<!DOCTYPE` in a client->OCI-P payload (dst port 2208, overridable by env var), ASCII or
  UTF-16, plus an any-port SOAP branch (`processOCIMessage` followed by `!DOCTYPE`). Broader than
  "DOCTYPE + SYSTEM/PUBLIC" to defeat character-reference obfuscation.
- No OCI-P dissector in MMT-DPI → payload-scan WORKAROUND accepted (status capped at PARTIAL).
- ASSUMED (user-stated): legitimate OCI-P never carries a DTD.

## Environment
- Repo: work/mmt-security (upstream Montimage/mmt-security main a78a4fd), MMT-DPI v1.7.10 (fd93012d)
- Runs inside docker image mmt-rulegen-dev:local (helper: work/dk.sh). cyberlab on host.
- Baseline regression: 19.SQLI failing pre-existing (rule 13).
