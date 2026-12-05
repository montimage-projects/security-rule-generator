# Mechanism: knockd (default knockd.conf) port knock 7000,8000,9000 then ssh vs normal connections

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack.pcap, knock 7000 8000 9000, nc to 22, then the close sequence 9000 8000 7000, attack-delay.pcap, knock -d 1000
  V-->>G: server replies
```

Attack traces: attack.pcap: knock 7000 8000 9000, nc to 22, then the close sequence 9000 8000 7000; attack-delay.pcap: knock -d 1000.
Benign traces: benign.pcap: single connections to 22, 7000, 8000, 80, 9000 six seconds apart.
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

## attack.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack traffic
```

Real lab capture of mode attack; the rule must fire.

## attack-delay.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack-delay traffic
```

Real lab capture of mode attack-delay; the rule must fire.

## benign.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: benign traffic
```

Real lab capture of mode benign; must stay silent (look-alike traces are reported only).

## References
- [MITRE ATT&CK](https://attack.mitre.org/) — T1205.001 Port Knocking (attack.mitre.org/techniques/T1205/001/)
