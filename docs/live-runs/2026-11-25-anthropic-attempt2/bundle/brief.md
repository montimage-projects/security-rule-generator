# Brief
Input: CVE-2021-44228 (Log4Shell)
ID: 230
Variant: JNDI lookup injection ${jndi:ldap|ldaps|rmi|dns://...} in plaintext HTTP request (URI, headers, body), plus basic obfuscation (${${lower:j}ndi...}, ${::-j}) -- ASSUMED
Protocol/port: HTTP, tcp 80/8080 -- ASSUMED
Intent: ATTACK -- ASSUMED
Thresholds: none (single request match) -- ASSUMED
PR: no
Issue: no
Mode: unattended
