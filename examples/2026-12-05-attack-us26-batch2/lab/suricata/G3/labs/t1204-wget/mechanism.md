# Mechanism: malicious link fetched with Wget

**Who is who:** the victim user is the lab's `generator` service running GNU Wget; the attacker's download server is the `victim` service, nginx serving the files in www/. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant U as generator (user running wget)
  participant S as victim (download server)
  U->>S: GET /invoice-2026-12.exe (User-Agent Wget/1.21.3)
  S-->>U: 200 application/octet-stream, body starts "MZ"
  U->>S: GET :8080/dl/update (User-Agent Wget/1.21.3)
  S-->>U: 200, body starts 0x7f "ELF"
```

The user is lured into running a link with a command-line downloader. A detector keys on the pair: the request comes from Wget (User-Agent Wget/<version>) and the response body starts with an executable magic (MZ for PE, 0x7f ELF), on any port. Wget fetching documents, or a browser fetching an executable, is normal. The files here are inert stand-ins (magic bytes and zeros).

## attack.pcap

```mermaid
sequenceDiagram
  participant U as generator
  participant S as victim
  U->>S: wget .exe on 80, wget ELF on 8080
```

Rule 1092320 fires (twice). Lab capture with the real wget binary.

## benign.pcap

```mermaid
sequenceDiagram
  participant U as generator
  participant S as victim
  U->>S: wget readme.txt, index.html, :8080/report.pdf, browser-UA download of the .exe
```

Rule 1092320 stays silent. Lab capture.

## References
- [GNU Wget manual](https://www.gnu.org/software/wget/manual/wget.html) — Wget identifies as "Wget/version"
- [T1204.001](https://attack.mitre.org/techniques/T1204/001/) — Malicious Link
