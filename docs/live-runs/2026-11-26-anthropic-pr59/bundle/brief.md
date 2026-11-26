# Brief
Input: CVE-2021-44228 (Log4Shell)
ID: 230
Variant/stage: HTTP request carrying a JNDI lookup (${jndi:ldap|rmi|dns|...://) in URI, User-Agent or other header, incl. common obfuscations. ASSUMED: port any (HTTP dissected by MMT)
Intent: ATTACK
Thresholds: none (single request match). ASSUMED
PR: no
Issue: no
Run mode: unattended; defaults accepted via ask_user recommended answers.
Lab: local checkout /opt/cyberlab/skills/cyberlab/scripts
Note: existing rule 77.log4shell_attack covers a fixed signature list; this run compares against it.
