# Mechanism: Port knocking with knockd (T1205.001)

**Who is who:** the knocking client is the lab's `generator` service (knock and ssh); the hidden server is the `victim` service (knockd watching eth0, iptables dropping TCP 22, sshd). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant C as Client (knock, ssh)
  participant S as Server (knockd + iptables + sshd)
  C->>S: SYN :7000
  S-->>C: RST
  C->>S: SYN :8000
  S-->>C: RST
  C->>S: SYN :9000
  S-->>C: RST
  Note over S: knockd inserts ACCEPT for the client on 22
  C->>S: SYN :22
  S-->>C: SYN-ACK, ssh session
```

knockd sniffs the interface and, when one source sends SYNs to the configured ports in order within seq_timeout, runs a command (here an iptables rule) that opens the hidden port for that source. The knock client opens one non-blocking TCP connect per port and closes it at once, so each knock port sees one SYN, answered by RST or nothing. A detector keys on a short run of unanswered SYNs to distinct ports followed, within seconds, by a successful handshake from the same host on another port.

## attack.pcap

```mermaid
sequenceDiagram
  participant C as generator
  participant S as victim
  C->>S: SYN 7000, 8000, 9000 (RST each)
  C->>S: ssh on 22 (SYN-ACK)
  C->>S: SYN 9000, 8000, 7000 (close)
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as generator (curl, ssh)
  participant S as victim
  C->>S: 6 HTTP requests on 8080
  C->>S: SYN 22 retransmitted, no answer
```

## References

- [T1205.001 Port Knocking](https://attack.mitre.org/techniques/T1205/001/)
- [knockd.conf example](https://github.com/jvinet/knock/blob/master/knockd.conf)
- [knock.c](https://github.com/jvinet/knock/blob/master/src/knock.c)
