# Mechanism: DHCP starvation with DHCPig (T1557.003)

**Who is who:** `generator` = attacker running DHCPig 2.7.3 (Kali) on the LAN, `victim` = the legitimate DHCP server (dnsmasq, pool .100-.139). Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant P as DHCPig (spoofed MACs)
  participant D as dnsmasq DHCP :67
  loop until the pool is empty
    P->>D: DHCPDISCOVER (new random chaddr, broadcast)
    D-->>P: DHCPOFFER
    P->>D: DHCPREQUEST
    D-->>P: DHCPACK
  end
  Note over P,D: legitimate clients now get no lease; a rogue server can answer them
```

## attack.pcap

```mermaid
sequenceDiagram
  participant P as dhcpig exhaust
  participant D as dnsmasq
  P->>D: DISCOVER burst, then REQUESTs
  D-->>P: OFFER/ACK until exhausted
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as 3 clients
  participant D as dnsmasq
  C->>D: DISCOVER, REQUEST (each client once)
  D-->>C: OFFER, ACK
```

## References

- [MITRE ATT&CK T1557.003](https://attack.mitre.org/techniques/T1557/003/)
- [DHCPig](https://github.com/kamorin/DHCPig)
- [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131)
