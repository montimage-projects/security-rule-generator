# Mechanism: Caldera FTP exfiltration (T1048.003)

**Who is who:** `generator` = compromised host where the Caldera ability commands run (bash + curl 8.x), `victim` = attacker's FTP drop server (pyftpdlib 2.2, TCP 21, passive data ports). Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant A as agent host (curl)
  participant F as FTP server :21
  A->>F: USER/PASS, PWD, EPSV, TYPE I
  A->>F: STOR 20261205HHMMSS-exfil-<paw>-staged.tar.gz
  A->>F: archive bytes on the passive data connection
  F-->>A: 226 Transfer complete
```

Caldera's stockpile ability d754878c names the remote file `$(date '+%Y%m%d%H%M%S')-exfil-#{paw}-$(basename $LocalFile)` and uploads it with `curl -T`; the Windows variant builds the same name. The STOR argument is cleartext.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as 2 agents (paws kxqvwd, pmtrza)
  participant F as FTP server
  A->>F: STOR <ts>-exfil-<paw>-staged.tar.gz (x2)
  F-->>A: 226
```

## benign.pcap

```mermaid
sequenceDiagram
  participant U as user (curl)
  participant F as FTP server
  U->>F: STOR report-q4.txt, STOR backup-20261205.tar.gz, LIST, RETR
  F-->>U: 226
```

## References

- [MITRE ATT&CK T1048.003](https://attack.mitre.org/techniques/T1048/003/)
- [Caldera stockpile ability d754878c](https://github.com/mitre/stockpile/blob/master/data/abilities/exfiltration/d754878c-17dd-46dc-891c-a993f8a10336.yml)
