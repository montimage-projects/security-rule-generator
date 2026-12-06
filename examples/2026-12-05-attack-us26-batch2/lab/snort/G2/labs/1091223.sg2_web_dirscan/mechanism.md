# Mechanism: wordlist web scanning (T1595.003)

**Who is who:** `generator` = scanner (dirb 2.22 or gobuster 3.8.2, Kali packages), `victim` = nginx on TCP 80. Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant S as dirb / gobuster
  participant W as nginx :80
  S->>W: GET /<random> (not-found calibration)
  loop every word of common.txt
    S->>W: GET /<word>
    W-->>S: 404 (most) or 200/301/403
  end
```

Both tools request one path per wordlist entry as fast as the server answers; almost every answer is 404.

## attack-dirb.pcap

```mermaid
sequenceDiagram
  participant S as dirb
  participant W as nginx
  S->>W: ~4614 GETs (one per word)
  W-->>S: mostly 404
```

## attack-gobuster.pcap

```mermaid
sequenceDiagram
  participant S as gobuster (10 threads)
  participant W as nginx
  S->>W: ~4614 GETs, User-Agent gobuster/3.8.2
  W-->>S: mostly 404
```

## benign.pcap

```mermaid
sequenceDiagram
  participant B as curl (Firefox UA)
  participant W as nginx
  B->>W: page views, two missing resources
  W-->>B: 200, two 404
```

## References

- [MITRE ATT&CK T1595.003](https://attack.mitre.org/techniques/T1595/003/)
- [gobuster](https://github.com/OJ/gobuster)
- [dirb](https://dirb.sourceforge.net/)
