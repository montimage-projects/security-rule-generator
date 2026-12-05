# Mission: Active Directory trust discovery LDAP filters (dsquery-style) and ordinary LDAP lookups, cleartext
- Scope: lab traces for Snort 3 rule(s) 1091340 (issue #91 batch 2, group G3)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091340
- Protocol: LDAP on TCP 389 (cleartext simple bind)
- Standards: T1482 Domain Trust Discovery (attack.mitre.org, fetched 2026-12-05): dsquery * -filter "(objectClass=trustedDomain)"; RFC 4511 searchRequest BER
- Method: ldapsearch sends the dsquery filter "(objectClass=trustedDomain)" and two variants to a real OpenLDAP server; dsquery itself is Windows-only and binds with Kerberos sign and seal by default, so this is a cleartext stand-in client
- Traces: attack.pcap (mode attack) — searchRequests; trustedDomain filters
- Traces: benign.pcap (mode benign) — ordinary searches; no trust discovery
- Generator: lab — real client and server
- Server/client: victim alpine:3.22 openldap (slapd, mdb); generator alpine:3.22 openldap-clients
- Destination: labs/1091340.ldap_trusted_domain in ~/experiments/attack-us26-b2/rulegen/snort-G3/repo; copied to examples/2026-12-05-attack-us26-batch2/lab/snort/G3/
- Out of scope: Windows-native clients (dsquery, PsExec, Explorer), encrypted variants

## Log
- 2026-12-05: snort-G3 issue #91 batch 2 → attack.pcap, benign.pcap
