# Mission: Active Directory trusted-domain discovery with dsquery (LDAP search filter objectClass=trustedDomain), and normal LDAP directory searches
- Scope: LDAP searches for trustedDomain objects, for Suricata rule 1092390
- Consumer: suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh --attack/--benign for rules 1092390
- Protocol: LDAP over TCP 389 (cleartext, no SASL sealing)
- Standards: T1482 Domain Trust Discovery (attack.mitre.org)
- Method: T1482 names dsquery * -filter "(objectClass=trustedDomain)"; the trustedDomain class (Microsoft AD schema) → gen.py writes an LDAPv3 simple bind, searchRequest with equalityMatch objectClass=trustedDomain and objectCategory=trustedDomain, a result entry and done
- Tool modes: dsquery = * -filter (objectClass=trustedDomain) — ATT&CK T1482 page; nltest /domain_trusts — not traced: Netlogon RPC, not LDAP
- Traces: attack.pcap — dsquery: searchRequest (objectClass=trustedDomain), (objectCategory=trustedDomain); rule 1092390 fires
- Traces: benign.pcap: user, domain and group searches; rule 1092390 stays silent
- Generator: crafted — no Active Directory domain controller in the lab; the rule keys on one BER-encoded filter in one message, which a crafted trace carries deterministically.
- Destination: labs/t1482-trustdisc
- Out of scope: SASL-sealed LDAP (the filter is encrypted there)

## Log
- 2026-12-05: suricata-G3 request → attack.pcap, benign.pcap
