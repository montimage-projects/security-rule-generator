## Question

CVE-2021-44228 (Log4Shell). Open points: (1) variant/stage: JNDI lookup injection ${jndi:ldap|rmi|dns|ldaps://...} in HTTP request fields (uri, user-agent, headers), incl. simple obfuscations? Existing rule 77 already covers uri/user-agent; (2) intent ATTACK; (3) thresholds: none (single-packet content match); (4) PR/issue? Note rule 77 already exists — the new rule would add coverage of other HTTP headers/body-less fields and more generic obfuscation handling.

Answer used: Variant: HTTP JNDI injection in uri, user_agent and other headers/ http fields, plus generic nested-lookup obfuscation normalization; intent ATTACK; no thresholds; PR: no; Issue: no.

## Question

Step 3 design for rule 230 (Log4Shell JNDI in cleartext HTTP): single-packet THEN rule, delay 0. Event 1: #em_log4shell_jndi(tcp.p_payload, tcp.payload_len) — bounded, allocation-free scan that URL-decodes, resolves nested lookups (${lower:x}, ${upper:x}, ${...:-x}) and base64 Authorization: Basic values, then looks for ${jndi:<ldap|ldaps|rmi|dns|iiop|corba|nis|nds|http(s)>://. Event 2: (ip.src != ip.dst) for addresses. Why tcp.p_payload not http.*: http.uri/http.user_agent are dissected but other headers (X-Api-Version, Authorization), bodies and malformed-method requests are not accessible (http.header cannot be used in rules: 'Data type not implemented'); this is a WORKAROUND, caps status at PARTIAL; DPI request would be written to docs/dpi-requests/. Existing rule 77 overlaps (uri+UA); new rule adds header/body/base64 and generic obfuscation. Approve design and accept the WORKAROUND?

Answer used: Yes: approve the design and accept the tcp.p_payload WORKAROUND (status capped at PARTIAL); write the DPI request file, do not file an issue.

