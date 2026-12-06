# Mechanism: port knocking with knockd (T1205.001)

**Who is who:** `generator` = remote operator running the knock 0.8 client, `victim` = host running knockd 0.8 (sniffs eth0) and sshd. Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant K as knock client
  participant H as host (knockd + sshd)
  K->>H: SYN :7000
  H-->>K: RST (port closed)
  K->>H: SYN :8000
  K->>H: SYN :9000
  Note over H: knockd matches the sequence within 5 s and runs its command (open SSH for this IP)
  K->>H: TCP :22 (now reachable)
```

Each knock is a lone SYN to a closed port; knockd watches with libpcap and runs the configured command when one source hits the sequence in order within seq_timeout.

## attack.pcap

```mermaid
sequenceDiagram
  participant K as knock
  participant H as knockd host
  K->>H: 7000,8000,9000 (open), :22, 9000,8000,7000 (close), 12345,54321,24680,13579
  H-->>K: RST to each knock
```

## benign.pcap

```mermaid
sequenceDiagram
  participant U as user (curl, nc)
  participant H as host (web :8000, API :9000, sshd)
  U->>H: 6 HTTP connections to 8000, 1 to 9000, :22 check
  H-->>U: 200 OK
```

## References

- [MITRE ATT&CK T1205.001](https://attack.mitre.org/techniques/T1205/001/)
- [knock / knockd](https://github.com/jvinet/knock)
