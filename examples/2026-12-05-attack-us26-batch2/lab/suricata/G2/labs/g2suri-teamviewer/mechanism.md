# Mechanism: TeamViewer TCP/UDP 5938 framing (synthetic)

**Who is who:** crafted traces: the client (TeamViewer endpoint) is 10.0.0.1, the TeamViewer server is 10.0.0.2 (craft_pcap.py fixed addresses).

```mermaid
sequenceDiagram
  participant C as client 10.0.0.1
  participant S as server 10.0.0.2
  C->>S: TCP/UDP 5938 packet starting 17 24
  S-->>C: 17 24 reply
```

TeamViewer prefers outbound TCP/UDP 5938. Its packets carry the 0x17 0x24 magic: at offset 0 on TCP, at offset 11 on UDP (nDPI). Only those bytes come from sources; the rest is filler, so these traces show how the writer read the sources, not a real session.

## attack-tcp.pcap

```mermaid
sequenceDiagram
  participant C as client
  participant S as server
  loop 3 times
    C->>S: 17 24 1B 00 00
    S-->>C: 17 24 1B 00 00
  end
```

Synthetic; the TCP rule must fire.

## attack-udp.pcap

```mermaid
sequenceDiagram
  participant C as client
  participant S as server
  C->>S: UDP 5938, bytes 11-12 = 17 24
  S-->>C: same framing
```

Synthetic; the UDP rule must fire.

## benign-tcp.pcap

```mermaid
sequenceDiagram
  C->>S: TLS record
  S-->>C: TLS record
```

Synthetic; stays silent.

## benign-udp.pcap

```mermaid
sequenceDiagram
  C->>S: UDP 5938 random bytes
  S-->>C: UDP reply
```

Synthetic; stays silent.

## References
- [nDPI teamviewer.c](https://raw.githubusercontent.com/ntop/nDPI/dev/src/lib/protocols/teamviewer.c) — the 17 24 magic on TCP and UDP
- [ET Open emerging.rules (suricata-7.0.3)](https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz) — sid 2008794/2008795 keep-alive
- [Ports and URLs used by TeamViewer](https://www.teamviewer.com/en-us/global/support/knowledge-base/teamviewer-remote/troubleshooting/ports-used-by-teamviewer/) — TCP/UDP 5938 primary, 443 and 80 fallback
- [MITRE ATT&CK T1219](https://attack.mitre.org/techniques/T1219/) — Remote Access Tools
