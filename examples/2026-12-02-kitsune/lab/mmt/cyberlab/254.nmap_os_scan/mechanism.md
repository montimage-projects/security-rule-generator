# Mechanism: nmap OS detection (-O)

**Who is who:** the attacker is the lab's `generator` service (nmap on Alpine); the victim is the `victim` service (nginx, port 80 open, 22/443/8080 closed). Addresses change per run: each `out/<trace>.md` lists them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, nmap -O)
  participant V as Victim (nginx)
  A->>V: SYN scan of the 4 ports (find one open, one closed)
  A->>V: SEQ probes: 6 SYNs, windows 1/63/4/4/16/512, TSval 0xFFFFFFFF
  A->>V: ECN probe: SYN+ECE+CWR, window 3
  A->>V: T2-T4 to the open port (no flags / SYN+FIN+PSH+URG / ACK)
  A->>V: T5-T7 to a closed port (SYN win 31337 / ACK / FIN+PSH+URG win 65535)
  A->>V: U1 (UDP to a closed port), IE (2 ICMP echo)
  V-->>A: replies whose fields nmap compares with its fingerprint database
```

nmap guesses the operating system by sending about 16 crafted probes and comparing the replies with its database. Several probes use flag combinations and window sizes that no normal TCP stack sends (SYN with FIN, window 31337), which is what a detector keys on.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as Victim
  A->>V: T3 SYN+FIN+PSH+URG win 256 (open port)
  A->>V: T5 SYN win 31337, T7 FIN+PSH+URG win 65535 (closed port)
  A->>V: ECN SYN+ECE+CWR win 3
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator, wget)
  participant V as Victim (nginx)
  loop 5 times
    C->>V: GET / (normal handshake)
    V-->>C: 200 OK
  end
```

## References
- https://nmap.org/book/osdetect-methods.html

