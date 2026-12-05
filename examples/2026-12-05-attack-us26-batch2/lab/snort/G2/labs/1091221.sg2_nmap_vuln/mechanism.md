# Mechanism: nmap NSE vulnerability scan (T1595.002)

**Who is who:** `generator` = scanner (nmap 7.99, Kali package), `victim` = web server (nginx 1.30 on TCP 80). Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant N as nmap (NSE)
  participant W as nginx :80
  N->>W: -sV service probes (GET / HTTP/1.0, OPTIONS, ...)
  N->>W: NSE vuln scripts: HTTP requests, User-Agent "Mozilla/5.0 (compatible; Nmap Scripting Engine; ...)"
  N->>W: GET /nmaplowercheck<epoch> (404 fingerprinting, http-* scripts)
  W-->>N: 200/301/404 responses
```

NSE's http library sends a fixed default User-Agent unless the user overrides `http.useragent`; several http-* scripts first request `/nmaplowercheck<time>` to learn the server's 404 behaviour.

## attack.pcap

```mermaid
sequenceDiagram
  participant N as nmap -sV --script vuln
  participant W as nginx
  N->>W: hundreds of NSE HTTP requests
  W-->>N: mostly 404
```

## benign.pcap

```mermaid
sequenceDiagram
  participant B as curl (Firefox UA)
  participant W as nginx
  B->>W: 2 rounds of page views (incl. favicon.ico and a missing page)
  W-->>B: 200, two 404
```

## References

- [MITRE ATT&CK T1595.002](https://attack.mitre.org/techniques/T1595/002/)
- [Nmap NSE usage and categories](https://nmap.org/book/nse-usage.html)
- [ET Open 2009358 ET SCAN Nmap Scripting Engine User-Agent Detected](https://rules.emergingthreats.net/open/)
