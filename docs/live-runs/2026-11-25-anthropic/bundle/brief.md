# Brief
Input: CVE-2021-44228 (Log4Shell)
ID: 230
Variant: HTTP request carrying a JNDI lookup (jndi + ldap/ldaps/rmi/dns), in URI / User-Agent / other headers, with ${...} obfuscation normalised
Intent: ATTACK
Thresholds: none (per-request)
PR: no
Issue: no
Lab: cyberlab local checkout /opt/cyberlab/skills/cyberlab/scripts found, but Docker daemon not reachable (`cyberlab doctor`) -> lab unavailable; external + crafted traces only; status at most PARTIAL.
MMT-DPI: 1.11.0 (d9775bf)
ASSUMED: port 80/any TCP port parsed by MMT as HTTP; HTTPS/TLS-encrypted payloads out of scope.
ASSUMED: ID 230 from next_rule_id.sh --series 230 (generated bundle series).
