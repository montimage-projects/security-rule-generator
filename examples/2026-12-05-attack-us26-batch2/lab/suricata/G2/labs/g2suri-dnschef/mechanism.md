# Mechanism: dnschef 0.4 (a395411) answers spoofed A records vs an unbound resolver; dnsmasq local answers as look-alike

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack.pcap, dig A bank/login.example.test at dnschef --fakeip 192.0.2.66 (6 queries)
  V-->>G: server replies
```

Attack traces: attack.pcap: dig A bank/login.example.test at dnschef --fakeip 192.0.2.66 (6 queries).
Benign traces: benign.pcap: the same queries answered by unbound local-data (TTL 3600/300); lookalike-dnsmasq.pcap: dnsmasq --address answers (look-alike, reported only).
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

## attack.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack traffic
```

Real lab capture of mode attack; the rule must fire.

## benign.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: benign traffic
```

Real lab capture of mode benign; must stay silent (look-alike traces are reported only).

## lookalike-dnsmasq.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: lookalike-dnsmasq traffic
```

Real lab capture of mode lookalike-dnsmasq; must stay silent (look-alike traces are reported only).

## References
- [MITRE ATT&CK](https://attack.mitre.org/) — T1565.002 Transmitted Data Manipulation (attack.mitre.org/techniques/T1565/002/)
