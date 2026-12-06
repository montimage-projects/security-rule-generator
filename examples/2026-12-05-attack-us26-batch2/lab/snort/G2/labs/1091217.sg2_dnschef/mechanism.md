# Mechanism: DNS answer spoofing with dnschef (T1565.002)

**Who is who:** `generator` = victim workstation's stub (dig), `victim` = the resolver it asks: dnschef 0.4 (attack) or dnsmasq (benign). 192.0.2.66 stands in for the attacker's redirect address. Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant W as workstation (dig)
  participant D as dnschef :53
  W->>D: A? www.examplebank.com
  D-->>W: A 192.0.2.66, flags QR AA RA, TTL 0, no authority/additional
```

dnschef builds each reply with dnslib: `DNSRecord(DNSHeader(id, bitmap, qr=1, aa=1, ra=1), q=d.q)` plus one `RR(qname, A, rdata)` with dnslib's default TTL 0 — an authoritative-and-recursive answer that expires immediately.

## attack.pcap

```mermaid
sequenceDiagram
  participant W as dig
  participant D as dnschef --fakeip 192.0.2.66
  W->>D: 10 A queries (with and without EDNS)
  D-->>W: 10 spoofed answers
```

## benign.pcap

```mermaid
sequenceDiagram
  participant W as dig
  participant D as dnsmasq
  W->>D: the same 10 A queries
  D-->>W: configured answers
```

## References

- [MITRE ATT&CK T1565.002](https://attack.mitre.org/techniques/T1565/002/)
- [dnschef source](https://github.com/iphelix/dnschef)
