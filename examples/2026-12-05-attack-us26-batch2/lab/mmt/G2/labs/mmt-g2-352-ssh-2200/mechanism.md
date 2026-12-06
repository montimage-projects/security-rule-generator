# Mechanism: SSH on a non-standard port (T1571)

**Who is who:** the client is the lab's `generator` service (OpenSSH ssh with sshpass); the server is the `victim` service (OpenSSH sshd on 22 and 2200). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant C as Client (ssh)
  participant S as Server (sshd :2200)
  S-->>C: SSH-2.0-OpenSSH_9.2p1 ...
  C->>S: SSH-2.0-OpenSSH_9.2p1 ...
  C->>S: KEXINIT, key exchange, encrypted session
```

Each SSH connection opens with a cleartext identification string "SSH-2.0-<software>" from both sides (RFC 4253 section 4.2), whatever the port. On TCP 2200 nothing else announces SSH, so a detector keys on the banner seen with neither port being 22.

## attack.pcap

```mermaid
sequenceDiagram
  participant C as generator (ssh -p 2200)
  participant S as victim (sshd)
  C->>S: 2 sessions on 2200, banners both ways
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as generator (ssh -p 22)
  participant S as victim (sshd)
  C->>S: 2 sessions on 22
```

## References

- [T1571 Non-Standard Port](https://attack.mitre.org/techniques/T1571/)
- [RFC 4253 section 4.2 Protocol Version Exchange](https://www.rfc-editor.org/rfc/rfc4253#section-4.2)
