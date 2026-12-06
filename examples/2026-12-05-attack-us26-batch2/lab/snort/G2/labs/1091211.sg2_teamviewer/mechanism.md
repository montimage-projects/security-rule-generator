# Mechanism: TeamViewer as an alternate C2 channel (T1219)

**Who is who:** crafted traces: 10.0.0.1 = TeamViewer client (compromised host), 10.0.0.2 = TeamViewer router/master server or the DNS resolver.

```mermaid
sequenceDiagram
  participant C as TeamViewer client
  participant D as DNS
  participant R as TeamViewer router :5938
  C->>D: A? masterN / routerN / pingN .teamviewer.com
  D-->>C: address
  C->>R: TCP 5938: 17 24 <cmd> ... (command frames), 17 24 1B 00 00 keep-alive
  C->>R: UDP 5938 (direct/P2P): counter byte, ..., 17 24 at bytes 11-12
```

TeamViewer frames its control messages with a fixed 0x17 0x24 header (data frames 0x11 0x30) on its own port 5938, outside TLS, so the header is visible to a sensor.

## attack-tcp.pcap

Roles: TeamViewer client = 10.0.0.1, TeamViewer router = 10.0.0.2

```mermaid
sequenceDiagram
  participant C as 10.0.0.1
  participant R as 10.0.0.2:5938
  C->>R: 17 24 0A ..
  R-->>C: 17 24 0B ..
  C->>R: 17 24 1B 00 00
  R-->>C: 17 24 1B 00 00
```

## attack-udp.pcap

Roles: TeamViewer client = 10.0.0.1, TeamViewer peer = 10.0.0.2

```mermaid
sequenceDiagram
  participant C as 10.0.0.1
  participant R as 10.0.0.2:5938
  C->>R: 6 datagrams, 17 24 at bytes 11-12
  R-->>C: 6 datagrams
```

## attack-dns.pcap

Roles: client = 10.0.0.1, DNS resolver = 10.0.0.2

```mermaid
sequenceDiagram
  participant C as 10.0.0.1
  participant D as 10.0.0.2:53
  C->>D: master3/router7/ping3.teamviewer.com
  D-->>C: answers
```

## benign.pcap

Roles: client = 10.0.0.1, servers (443, DNS, RTP sink, HTTP on 5938) = 10.0.0.2

```mermaid
sequenceDiagram
  participant C as 10.0.0.1
  participant S as 10.0.0.2
  C->>S: TLS 443 records, DNS www.teamviewer.com, RTP-like UDP, HTTP on 5938
```

## References

- [MITRE ATT&CK T1219](https://attack.mitre.org/techniques/T1219/)
- [nDPI teamviewer.c](https://github.com/ntop/nDPI/blob/dev/src/lib/protocols/teamviewer.c)
- [ET Open rules](https://rules.emergingthreats.net/open/) (2008794, 2008795, 2060630)
