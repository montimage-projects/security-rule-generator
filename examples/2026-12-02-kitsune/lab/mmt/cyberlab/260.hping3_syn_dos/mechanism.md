# Mechanism: hping3 SYN flood

**Who is who:** the attacker is the lab's `generator` service (hping3 on Debian); the victim is the `victim` service (nginx on port 80). Addresses change per run: each `out/<trace>.md` lists them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, hping3 -S)
  participant V as Victim (nginx :80)
  loop 3000 times, every 1 ms
    A->>V: SYN (20-byte TCP header, no options, window 64)
    V-->>A: SYN, ACK (half-open connection)
    A->>V: RST (the attacker's kernel knows no such connection)
  end
```

A SYN flood fills the victim's backlog of half-open connections. hping3 builds the TCP header itself: by default it carries no TCP options (window 64), while every SYN a normal operating system sends carries at least an MSS option. The rate and the bare header are what a detector keys on.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as Victim
  A->>V: 3000 option-less SYNs at 1000 per second
  V-->>A: SYN, ACK each
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (curl)
  participant V as Victim
  loop 5 times
    C->>V: SYN with options, GET /
    V-->>C: 200 OK
  end
```

## References
- https://linux.die.net/man/8/hping3
- https://www.rfc-editor.org/rfc/rfc4987

