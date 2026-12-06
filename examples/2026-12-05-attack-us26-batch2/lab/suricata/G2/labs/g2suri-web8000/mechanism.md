# Mechanism: normal HTTP clients to web services on ports 8000 and 9000 (parallel connections), a look-alike for the knock-port rule

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: none (look-alike only)
  V-->>G: server replies
```

Attack traces: none (look-alike only).
Benign traces: benign-web.pcap: 28 HTTP requests, 7 parallel connections per burst, to http.server on 8000 and 9000.
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

## benign-web.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: benign-web traffic
```

Real lab capture of mode benign-web; must stay silent (look-alike traces are reported only).

## References
- [MITRE ATT&CK](https://attack.mitre.org/) — none — benign look-alike capture for T1205.001 rule 1092209
