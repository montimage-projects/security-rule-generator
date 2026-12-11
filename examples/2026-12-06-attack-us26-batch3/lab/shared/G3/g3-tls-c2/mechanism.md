# Mechanism — g3-tls-c2 (real TLS 1.2; SNI + self-signed cert markers)

## Who is who
- victim 198.51.100.64/27, python:3.12-slim — a TLS 1.2 server (stdlib ssl) with a self-signed cert
  (CN=WIN-7PACILN5L1G, subject==issuer); answers a fixed 2-byte response. Executes nothing.
- generator python:3.12-slim — a TLS 1.2 client (stdlib ssl) that opens a few connections, each
  setting the per-mode SNI, sends a short inert payload, reads the reply.
- capture cyberlab/tools:local — tcpdump sidecar, out/<mode>.pcap, tcp port 443.

TLS 1.2 is forced on both ends so the server Certificate message is in cleartext (TLS 1.3 encrypts it),
making subject/issuer readable to a detector. Application data stays encrypted and is not asserted on.

```mermaid
sequenceDiagram
  participant C as generator (TLS client)
  participant S as victim (TLS 1.2 server, self-signed)
  C->>S: ClientHello (server_name = per-mode SNI)
  S-->>C: ServerHello, Certificate (self-signed, cleartext in TLS1.2)
  C->>S: Finished, Application Data (encrypted, inert)
  S-->>C: Application Data (encrypted)
```

## Traces
- **msf-tls.pcap (T1573.002)** — encrypted channel to a C2 over TLS: ClientHello with no SNI; the
  server presents a self-signed cert. On the wire, indistinguishable from benign TLS except for the
  self-signed cert heuristic and the absence of SNI — writers decide whether to rule on it.
- **cloud-onedrive.pcap (T1537)** — SNI onedrive.live.com (upload to a personal cloud account).
- **cloud-gdrive.pcap (T1567.002)** — SNI www.googleapis.com (Google Drive upload API host).
- **benign.pcap** — SNI www.example.com, ordinary HTTPS; no cloud/C2 SNI.

Note: cloud exfil over a legitimate provider's TLS looks like normal use of that provider; the SNI is
the only cleartext discriminator, and benign traffic to the same provider carries the same SNI.

## References
- T1573.002 https://attack.mitre.org/techniques/T1573/002/
- T1537 https://attack.mitre.org/techniques/T1537/
- T1567.002 https://attack.mitre.org/techniques/T1567/002/
