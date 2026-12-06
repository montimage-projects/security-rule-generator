# Mechanism: dnscat2 (iagox86, 42f8d78) C client to Ruby server over DNS, domain and direct modes, vs normal lookups

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack-domain.pcap, client with domain=c2.example.test, exec session, 25 s, attack-direct.pcap, no domain (dnscat. prefix), 25 s
  V-->>G: server replies
```

Attack traces: attack-domain.pcap: client with domain=c2.example.test, exec session, 25 s; attack-direct.pcap: no domain (dnscat. prefix), 25 s.
Benign traces: benign.pcap: dig A/TXT/MX/CNAME lookups including hex-looking CDN/telemetry names.
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

## attack-domain.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack-domain traffic
```

Real lab capture of mode attack-domain; the rule must fire.

## attack-direct.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack-direct traffic
```

Real lab capture of mode attack-direct; the rule must fire.

## benign.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: benign traffic
```

Real lab capture of mode benign; must stay silent (look-alike traces are reported only).

## References
- [MITRE ATT&CK](https://attack.mitre.org/) — T1071.004 Application Layer Protocol: DNS (attack.mitre.org/techniques/T1071/004/)
