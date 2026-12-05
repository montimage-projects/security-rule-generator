# Mechanism: DNS command and control with dnscat2 (T1071.004)

**Who is who:** the implant is the lab's `generator` service (dnscat2 C client); the C2 server is the `victim` service (dnscat2 Ruby server on UDP 53). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant C as Implant (dnscat2 client)
  participant S as C2 server (dnscat2 server)
  loop poll about every second
    C->>S: TXT/CNAME/MX? dnscat.<hex> or <hex>.tunnel.example
    S-->>C: answer carrying hex-encoded data
  end
```

dnscat2 carries its own reliable session protocol inside DNS names: every message is hex-encoded and either prefixed with the tag "dnscat." (sent straight to the server) or followed by the attacker's domain (reaching the server through the resolver hierarchy). The client polls continuously, so a host sends many queries with long all-hex labels to one domain. A detector keys on the dnscat tag, or on repeated long hex labels under one base domain.

## tag.pcap

```mermaid
sequenceDiagram
  participant C as generator (dnscat --dns server=)
  participant S as victim (dnscat2.rb)
  C->>S: dnscat.<hex> queries for 20 s
```

## domain.pcap

```mermaid
sequenceDiagram
  participant C as generator (dnscat --dns domain=tunnel.example)
  participant S as victim (dnscat2.rb)
  C->>S: <hex>.tunnel.example queries for 20 s
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as generator (dig)
  participant S as victim
  C->>S: 25 ordinary lookups
```

## References

- [T1071.004 Application Layer Protocol: DNS](https://attack.mitre.org/techniques/T1071/004/)
- [dnscat2 doc/protocol.md](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
