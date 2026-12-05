# Mechanism: SSH on a non-standard port (T1571)

**Who is who:** the `generator` service is the SSH client (OpenSSH 10.x `ssh`), the `victim` service is the SSH server (OpenSSH `sshd` listening on TCP 22 and TCP 2200). Docker assigns the addresses on each run; each trace's `out/<trace>.md` lists them.

```mermaid
sequenceDiagram
  participant C as Client (ssh)
  participant S as Server (sshd :2200)
  C->>S: TCP SYN to 2200
  C->>S: SSH-2.0-OpenSSH_10.x (identification string, cleartext)
  S-->>C: SSH-2.0-OpenSSH_10.x
  C->>S: KEXINIT / key exchange
  Note over C,S: everything after NEWKEYS is encrypted
```

SSH (RFC 4253 section 4.2) starts with a cleartext identification string `SSH-protoversion-softwareversion` from both sides. Running SSH on a port other than 22 (T1571) does not change those bytes, so the first client payload of a TCP flow to a non-22 port beginning `SSH-` is the protocol/port mismatch.

## attack.pcap

```mermaid
sequenceDiagram
  participant C as ssh -p 2200
  participant S as sshd :2200
  loop 3 sessions
    C->>S: SSH-2.0-… then encrypted session (id, ls, cat)
  end
```

Three password sessions to TCP 2200.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as ssh -p 22
  participant S as sshd :22
  loop 3 sessions
    C->>S: SSH-2.0-… then encrypted session
  end
```

The same sessions on the standard port.

## References

- [MITRE ATT&CK T1571 Non-Standard Port](https://attack.mitre.org/techniques/T1571/)
- [RFC 4253 section 4.2, Protocol Version Exchange](https://www.rfc-editor.org/rfc/rfc4253#section-4.2)
