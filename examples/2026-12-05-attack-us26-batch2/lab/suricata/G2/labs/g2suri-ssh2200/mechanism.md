# Mechanism: OpenSSH session on non-standard port 2200 (attack) vs port 22 (benign)

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: ssh client logs in to sshd listening on TCP 2200 (two sessions, key auth, runs id/uname)
  V-->>G: server replies
```

Attack traces: ssh client logs in to sshd listening on TCP 2200 (two sessions, key auth, runs id/uname).
Benign traces: the same ssh session on TCP 22.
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

## References
- [MITRE ATT&CK](https://attack.mitre.org/) — T1571 Non-Standard Port (attack.mitre.org/techniques/T1571/)
