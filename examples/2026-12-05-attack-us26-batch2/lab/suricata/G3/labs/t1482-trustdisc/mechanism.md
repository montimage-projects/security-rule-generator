# Mechanism: dsquery trusted-domain discovery over LDAP

**Who is who:** the attacker is 10.0.0.15 running dsquery; the victim is 10.0.0.10, the domain controller. Crafted traces (synthetic, `gen.py`, standard library only): fixed addresses, named in each trace's Roles line.

```mermaid
sequenceDiagram
  participant A as 10.0.0.15 (dsquery)
  participant DC as 10.0.0.10 (DC, LDAP 389)
  A->>DC: bindRequest
  A->>DC: searchRequest filter (objectClass=trustedDomain)
  DC-->>A: searchResEntry CN=partner.local,CN=System,...
  DC-->>A: searchResDone
```

Trust relationships are stored in Active Directory as trustedDomain objects under CN=System. dsquery (and other LDAP tools) list them with a search whose filter names that class. In a cleartext LDAP search the filter is BER: an equalityMatch with the attribute objectClass or objectCategory and the value trustedDomain. Normal clients search users, groups and computers, not trust objects.

## attack.pcap
Roles: attacker = 10.0.0.15, victim = 10.0.0.10

```mermaid
sequenceDiagram
  participant A as 10.0.0.15
  participant DC as 10.0.0.10
  A->>DC: bind, 2 trustedDomain searches
```

Rule 1092390 fires. Synthetic (crafted).

## benign.pcap
Roles: client = 10.0.0.15, server = 10.0.0.10

```mermaid
sequenceDiagram
  participant C as 10.0.0.15
  participant DC as 10.0.0.10
  C->>DC: bind, user, domain and group searches
```

Rule 1092390 stays silent. Synthetic (crafted).

## References
- [T1482](https://attack.mitre.org/techniques/T1482/) — Domain Trust Discovery (dsquery example)
- [trustedDomain class](https://learn.microsoft.com/en-us/windows/win32/adschema/c-trusteddomain)
- [ADSI binding with encryption](https://learn.microsoft.com/en-us/windows/win32/adsi/binding-with-encryption) — sealing only with ADS_USE_SEALING
