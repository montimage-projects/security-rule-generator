# Mechanism: DHCP starvation with DHCPig and a rogue DHCP server (T1557.003)

**Who is who:** the attacker is the lab's `generator` service (192.0.2.67: DHCPig, then the rogue server emulator); the legitimate DHCP server is the `victim` service (192.0.2.66, dnsmasq, pool .80-.94). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (DHCPig, rogue server)
  participant L as Legitimate DHCP server
  loop random client MACs
    A->>L: DISCOVER chaddr=random
    L-->>A: OFFER
    A->>L: REQUEST
    L-->>A: ACK (pool shrinks)
  end
  Note over A,L: pool empty
  A-->>A: new client DISCOVER
  A->>A: rogue OFFER/ACK, router and DNS = attacker
```

DHCPig sends DHCP DISCOVERs with a new random client hardware address each time and completes the lease, so the legitimate server runs out of addresses. A rogue DHCP server on the segment then answers new clients with the attacker as default gateway and DNS server (T1557.003). A detector keys on many distinct client MACs discovering in seconds, and on OFFER/ACK messages from a second server identifier on the segment.

## starvation.pcap

```mermaid
sequenceDiagram
  participant A as generator (pig.py)
  participant L as victim (dnsmasq)
  A->>L: DISCOVERs from random MACs
  L-->>A: OFFER/ACK until the pool is empty
```

## rogue.pcap

```mermaid
sequenceDiagram
  participant A as generator
  participant L as victim (dnsmasq)
  A->>L: 20 s of pig.py
  A->>A: 2 new clients served by the rogue server 192.0.2.67
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as generator (3 clients)
  participant L as victim (dnsmasq)
  C->>L: DISCOVER, REQUEST x3
  L-->>C: OFFER, ACK x3
```

## References

- [T1557.003 DHCP Spoofing](https://attack.mitre.org/techniques/T1557/003/)
- [CAPEC-697 DHCP Spoofing](https://capec.mitre.org/data/definitions/697.html)
- [DHCPig](https://github.com/kamorin/DHCPig)
