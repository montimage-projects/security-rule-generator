# Mechanism: DNS response spoofing with dnschef (T1565.002)

**Who is who:** the victim's resolver client is the lab's `generator` service (dig); the DNS server is the `victim` service: dnschef in the attack trace, dnsmasq in the benign and lookalike traces. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant C as Victim host (dig)
  participant D as dnschef (UDP 53)
  C->>D: A? www.bank.example (EDNS OPT)
  D-->>C: A 192.0.2.66, AA=1, RA=1, TTL 0, no OPT
```

dnschef is a DNS proxy that answers chosen names with attacker-chosen records ("cooked" answers) and forwards the rest. It builds each cooked reply as DNSRecord(DNSHeader(id, bitmap, qr=1, aa=1, ra=1), q=query) with RR(qname, type, rdata) and no ttl argument, so dnslib's default ttl=0 is used and no authority or additional record (not even the EDNS OPT the client sent) is returned. A detector keys on that combination: authoritative answer, TTL 0, empty authority and additional sections.

## attack.pcap

```mermaid
sequenceDiagram
  participant C as generator (dig)
  participant D as victim (dnschef)
  C->>D: 12 A queries for bank names
  D-->>C: 192.0.2.66, AA=1, TTL 0
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as generator (dig)
  participant D as victim (dnsmasq, TTL 3600)
  C->>D: the same 12 queries
  D-->>C: real records, TTL 3600
```

## lookalike.pcap

```mermaid
sequenceDiagram
  participant C as generator (dig)
  participant D as victim (dnsmasq defaults)
  C->>D: the same 12 queries
  D-->>C: host records, TTL 0
```

## References

- [T1565.002 Transmitted Data Manipulation](https://attack.mitre.org/techniques/T1565/002/)
- [dnschef.py](https://github.com/iphelix/dnschef/blob/master/dnschef.py)
- [dnslib RR (ttl=0 default)](https://github.com/paulc/dnslib/blob/master/dnslib/dns.py)
