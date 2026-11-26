## Question

CVE-2021-44228 (Log4Shell). Rule 77.log4shell_attack already exists (signature list on http.uri/user_agent). Proposed scope: variant = HTTP request carrying a JNDI lookup (${jndi:ldap|rmi|dns|...://) in URI, User-Agent or other header incl. obfuscated forms, port 80/8080 any; intent ATTACK; thresholds: none (single-request match); no PR, no mmt-dpi issue. OK?

Answer used: Yes: ATTACK rule, single HTTP request, JNDI lookup incl. common obfuscations in http.uri / user_agent / other available header attrs; no thresholds; PR: no; Issue: no.

## Question

Step 3 design. Attack: Log4Shell — an attacker sends any HTTP request whose URI/headers/body hold a Log4j lookup `${jndi:ldap|rmi|dns|...://attacker/x}`, possibly obfuscated (`${::-j}`, `${lower:..}`, `${env:X:-}`) or percent-encoded; vulnerable log4j resolves it and loads remote code. Rule 230 design: type ATTACK, THEN delay 0. Event 1 (packet): `#em_find_log4shell(http.p_data, http.p_data_len)==1` — bounded copy of the HTTP message (<=8 KB) after a cheap prefilter for `${`/%24%7B, percent-decode, lowercase, iteratively reduce innermost `${..:-x}`, `${lower:x}`, `${upper:x}`, then alert on `${jndi:<ldap|ldaps|rmi|dns|iiop|corba|nis|http|https>:`; also decode `Authorization: Basic` base64 and re-scan. Event 2: `(ip.src != ip.dst)` for addresses. No back-references/window. False positives: legit text containing `${jndi:ldap:` (security blogs over HTTP, WAF logs). Known limits: TLS, split across TCP segments, double-encoding, exotic lookups (sys:, base64:, date:). Rationale vs rule 77: scans all headers/body (not only URI+UA, and not only when both attributes exist), covers the plain `${jndi:ldap://` form. Approve?

Answer used: Approved as designed.

