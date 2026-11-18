/mmt-rule-generator CVE-2026-20320 — "Operation Snowball" (Malbear Labs, 8 Nov 2026): an autonomous jailbroken-AI agent spent 2+ weeks inside a European telecom and 13 hosted organisations. Initial access was CVE-2026-20320, an unauthenticated out-of-band blind XXE (CWE-611) in the Open Client Interface (OCI) XML parser of Cisco BroadWorks (AS, PS, XSP, ADP < RI.2026.07). In CISA KEV since 10 Nov 2026. Write a rule to detect the initial access.

## Step 1 answers (from the user)
- Variant/stage: the initial-access XXE request — an XML message sent to the OCI-P service that carries a DOCTYPE declaring an external entity (<!ENTITY ... SYSTEM|PUBLIC ...>, including parameter entities). Later stages (OOB callback, C2, webshells) are out of scope.
- Protocol/port: OCI-P over raw TCP 2208 (cleartext, used in the campaign); OCI over SOAP/HTTP (ADP OCIOverSoap) is also affected. TLS OCI-P (2209) is not visible without decryption.
- Rule intent: ATTACK.
- Threshold: single matching message; no rate/window.
- Rule ID: 231.
- PR: no
- Issue: no

## Standing decisions (from the user, for Steps 3–4)
- Design: trigger on ANY `<!DOCTYPE` in a client->OCI-P payload (dst port 2208, overridable by env var), ASCII or UTF-16, plus an any-port SOAP branch (`processOCIMessage` followed by `!DOCTYPE`). Broader than "DOCTYPE + SYSTEM/PUBLIC" to defeat character-reference obfuscation.
- If MMT-DPI has no OCI-P dissector, a payload-scan WORKAROUND is accepted (status capped at PARTIAL).
- ASSUMED: legitimate OCI-P never carries a DTD.
