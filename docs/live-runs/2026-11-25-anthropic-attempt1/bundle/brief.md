# Brief
Input: CVE-2021-44228 (Log4Shell)
ID: 230
Variant: JNDI lookup injection (${jndi:ldap|ldaps|rmi|dns|...://) in HTTP request fields (uri, user-agent, other headers), incl. nested-lookup obfuscation (${lower:..}, ${::-j}, ${env:X:-j}, URL-encoding)  — ASSUMED
Protocol/port: HTTP cleartext, tcp/80 (any port classified as HTTP) — ASSUMED
Intent: ATTACK — ASSUMED
Thresholds: none (single request content match) — ASSUMED
PR: no
Issue: no
Lab: unavailable (Docker daemon not reachable; cyberlab doctor failed) -> crafted pcaps, status at most PARTIAL for order/timing (n/a here)
Note: existing rule 77.log4shell_attack covers uri + user_agent via signature list (and mislabels CVE-2021-44832).
