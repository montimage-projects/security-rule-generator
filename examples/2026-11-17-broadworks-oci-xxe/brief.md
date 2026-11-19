# Brief — Operation Snowball / CVE-2026-20320 (Cisco BroadWorks OCI-P XXE)

ID: 232
Attack: "Operation Snowball" (Malbear Labs, 8 Nov 2026): an autonomous jailbroken-AI agent spent 2+ weeks
inside a European telecom and 13 hosted organisations. Initial access: CVE-2026-20320, unauthenticated
out-of-band blind XXE (CWE-611) in the Open Client Interface (OCI) XML parser of Cisco BroadWorks
(AS, PS, XSP, ADP < RI.2026.07). CISA KEV 10 Nov 2026, federal due date 24 Nov 2026.

Variant/stage to detect: the initial-access XXE request — an XML message sent to the OCI-P service that
carries a DOCTYPE declaring an external entity (<!ENTITY ... SYSTEM|PUBLIC ...>, incl. parameter entities).
Protocol/port: OCI-P over raw TCP (2208 cleartext, used in the campaign); OCI over SOAP/HTTP also affected
(ADP OCIOverSoap). TLS OCI-P (2209) is not visible without decryption.

Rule intent: ATTACK
Threshold: single matching message; no rate/window.
PR: no
Issue: no

Checkout: sandbox clone of upstream Montimage/mmt-security main (a78a4fd) in $WORK/mmt-security,
built and tested in Docker image mmt-rulegen-dev:local (FROM mmt/mmt-security:e2e-probe18, MMT-DPI 1.10.2).

ASSUMED: ID 231 instead of the script's 230, because 230 is already used by the Danfoss experiment bundle
(not yet upstream); 231 verified free with next_rule_id.sh --check. (Renumbered to 232 on 2026-11-19:
231 is now the OCPP 1.6-J charging-limit rule, Montimage/mmt-security PR #25.)
ASSUMED: Detection of later stages (OOB callback, Sliver C2, webshells) is out of scope for this rule.

## Step 3/4 decisions (user, 2026-11-17)
- Design approved: trigger on ANY `<!DOCTYPE` in a client->OCI-P (dst port 2208, env MMT_SEC_OCIP_PORT) payload, ASCII or UTF-16,
  plus any-port SOAP branch (`processOCIMessage` followed by `!DOCTYPE`). Broader than "DOCTYPE + SYSTEM/PUBLIC" to defeat
  character-reference obfuscation.
- WORKAROUND accepted (payload scan, no OCI-P dissector) -> status capped at PARTIAL.
- ASSUMED: legitimate OCI-P never carries a DTD.
