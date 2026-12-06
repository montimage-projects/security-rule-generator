# Mechanism: TeamViewer as a remote access C2 channel (T1219)

**Who is who:** crafted traces: the TeamViewer client is 198.51.100.23; TeamViewer's master/router server stand-in is 203.0.113.59; a peer for direct UDP is 203.0.113.77; the DNS resolver is 198.51.100.2; a web server is 203.0.113.80.

```mermaid
sequenceDiagram
  participant C as TeamViewer client
  participant D as DNS resolver
  participant R as TeamViewer router (5938)
  C->>D: A? master7.teamviewer.com, router12.teamviewer.com
  C->>R: TCP 5938: 17 24 ... (CMD), 11 30 ... (data), 17 24 1B 00 00 keep-alive
  C->>R: UDP 5938 / P2P: counter, ..., 17 24 at offset 11
  Note over C,R: falls back to TCP 443, then TCP 80 (HTTP, User-Agent DynGate)
```

TeamViewer clients connect outbound to TeamViewer's master and router servers (master*.teamviewer.com, router*.teamviewer.com) on TCP/UDP 5938, falling back to TCP 443 and 80, and may then talk peer to peer over UDP. nDPI recognises its TCP messages by the first two bytes 0x17 0x24 (then 0x11 0x30) and its UDP datagrams by 0x17 0x24 at offset 11; ET Open matches the 5-byte keep-alive 17 24 1B 00 00 and the HTTP User-Agent "Mozilla/4.0 (compatible; MSIE 6.0; DynGate)". A detector keys on those bytes, on port 5938, and on the DNS lookups of TeamViewer's server names.

## tv-tcp.pcap
Roles: client = 198.51.100.23; TeamViewer server = 203.0.113.59; second TeamViewer server (443) = 203.0.113.60; web fallback = 203.0.113.80; DNS = 198.51.100.2

```mermaid
sequenceDiagram
  participant C as client
  participant R as server
  C->>R: TCP 5938 session (17 24, 11 30 x3 each way, keep-alive)
  C->>R: TCP 443 session to 203.0.113.60 (same messages)
  C->>R: HTTP GET, User-Agent DynGate (port 80)
```

## tv-udp.pcap
Roles: client = 198.51.100.23; TeamViewer server = 203.0.113.59; peer = 203.0.113.77; DNS = 198.51.100.2

```mermaid
sequenceDiagram
  participant C as client
  participant R as server / peer
  C->>R: 6 datagrams each way on UDP 5938
  C->>R: 6 datagrams each way on UDP 61544 to 40122
```

## benign.pcap
Roles: client = 198.51.100.23; web = 203.0.113.80; media peer = 203.0.113.77; DNS = 198.51.100.2

```mermaid
sequenceDiagram
  participant C as client
  participant W as web / peer
  C->>W: TLS on 443, HTTP on 80
  C->>W: 300 RTP-like UDP datagrams
```

## References

- [T1219 Remote Access Tools](https://attack.mitre.org/techniques/T1219/)
- [nDPI teamviewer.c](https://github.com/ntop/nDPI/blob/dev/src/lib/protocols/teamviewer.c)
- [TeamViewer KB: Ports and URLs used by TeamViewer](https://www.teamviewer.com/en/global/support/knowledge-base/teamviewer-remote/troubleshooting/ports-used-by-teamviewer/)
- [ET Open rules (emerging-remote_access.rules, emerging-info.rules)](https://rules.emergingthreats.net/open/suricata-7.0.3/)
