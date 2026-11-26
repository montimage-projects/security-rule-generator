## Question

Intake for CVE-2021-44228 (Log4Shell): (1) variant/stage: JNDI lookup injection string ${jndi:ldap|ldaps|rmi|dns://...} delivered in HTTP request (URI, headers, e.g. User-Agent/X-Api-Version, body), including simple obfuscations (${${lower:j}ndi...}); port 80/8080 plaintext HTTP. (2) intent: ATTACK. (3) thresholds: none (single-request match), propose. (4) PR: no, Issue: no. Proceed with these?

Answer used: Yes: HTTP JNDI injection (URI/headers/body, plain + basic obfuscation), intent ATTACK, no thresholds, PR: no, Issue: no.

## Question

Design for rule 230 (log4shell_jndi_http). Attack: log4j expands ${jndi:ldap://attacker/x} found in any logged HTTP field, leading to remote class load. Rule: single-packet signature, type ATTACK, THEN delay 0. Event 1: #em_log4shell_jndi(http.p_payload, tcp.payload_len)==1 — the helper URL-decodes (2 passes), lower-cases, resolves nested obfuscation lookups (${lower:x}, ${upper:x}, ${::-x}, ${env:X:-x}) innermost-first, then matches "${jndi:" + ldap|ldaps|rmi|dns|iiop|corba|nis|http(s) + "://". Event 2: (ip.src != ip.dst) to print IPs. Covers URI, any header, body in the first segment; FP risk: legit documentation text containing ${jndi:ldap:// (rare). It adds coverage over rule 77 (plain form, other headers, generic nesting). Approve?

Answer used: Approve as designed.

## Question

Feasibility: http.p_payload, tcp.payload_len, ip.src/dst are SUPPORTED for V1-V5 (extracted on nhnghia traces, e.g. user-agent-ev0: http.p_payload 30 pkts). The malformed variant I4 (payload placed in the HTTP method position, ldap-http-method-ev*) is not classified as HTTP by MMT-DPI (http.method count 9 = only the 9 Exploit.class downloads; request frame 4 yields no http.p_payload); only tcp.p_payload carries it. Options: (a) accept HTTP-only rule, record I4 as an unfixed GAP with a DPI request file docs/dpi-requests/230.log4shell_jndi_http.md (no issue filed); (b) workaround scanning tcp.p_payload for all TCP (any protocol, higher cost, wider FP surface). Choose?

Answer used: (a) HTTP-only rule on http.p_payload; I4 recorded as GAP with a DPI request file, not filed; status capped at PARTIAL.

