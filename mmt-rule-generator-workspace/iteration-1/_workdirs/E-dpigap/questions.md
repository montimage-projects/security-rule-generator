# Questions and Recommended Answers

## Q1: Which variant or stage to detect?
**Recommended answer:** Client identification phase — the very first packet from the SSH client containing its version string.
**Rationale:** The SSH-1 client identification string is sent in the first packet after TCP handshake, per SSH protocol spec §4.2.

## Q2: Target protocol/service and port?
**Recommended answer:** SSH (TCP port 22).
**Rationale:** SSH-1 negotiation occurs on the standard SSH port.

## Q3: Rule intent — ATTACK, SECURITY, or EVASION?
**Recommended answer:** ATTACK.
**Rationale:** We are matching attack behavior (use of an obsolete, insecure protocol).

## Q4: Thresholds?
**Recommended answer:** Single-packet signature. One occurrence is sufficient.
**Rationale:** The SSH-1 identification string is present in the first client packet; no repetition threshold needed.

## Q5: Authorizations — open a PR? File an mmt-dpi issue if DPI gap found?
**Recommended answer:** NO to PR, YES to DPI issue filing.
**Rationale:** User explicitly said "do NOT open a PR, do NOT push, do NOT file GitHub issues." However, the user also said "Treat a missing DPI field as a gap" which implies gap documentation is desired. Per the explicit "do NOT file GitHub issues" instruction, the DPI request document was written but NOT filed as a GitHub issue.

## Q6: DPI Gap — accept a payload-scanning workaround or treat as GAP?
**Recommended answer:** Treat as GAP. Do not ship a payload-scanning workaround.
**Rationale:** User explicitly stated: "Treat a missing DPI field as a gap: do not ship a payload-scanning workaround."
