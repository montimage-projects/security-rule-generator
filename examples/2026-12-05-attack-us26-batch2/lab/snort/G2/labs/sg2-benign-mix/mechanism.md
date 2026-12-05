# Mechanism: benign office mix

**Who is who:** `generator` = workstation (curl, dig, ssh, ping), `victim` = office server (nginx :80, python http.server :8000, sshd :22, dnsmasq :53, pyftpdlib :21). Addresses: see `out/mix.md`.

```mermaid
sequenceDiagram
  participant W as workstation
  participant S as office server
  W->>S: HTTP page views (:80, :8000)
  W->>S: DNS lookups
  W->>S: SSH session (:22)
  W->>S: FTP upload/download
  W->>S: ping
```

Not an attack: this trace is the false-positive check shared by all snort-G2 rules.

## mix.pcap

```mermaid
sequenceDiagram
  participant W as workstation
  participant S as server
  W->>S: web, DNS, SSH, FTP, ICMP in about a minute
  S-->>W: normal answers
```

## References

- [RFC 1035 DNS](https://www.rfc-editor.org/rfc/rfc1035), [RFC 959 FTP](https://www.rfc-editor.org/rfc/rfc959), [RFC 4253 SSH](https://www.rfc-editor.org/rfc/rfc4253)
