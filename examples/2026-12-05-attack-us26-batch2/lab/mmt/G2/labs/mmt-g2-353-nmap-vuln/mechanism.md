# Mechanism: nmap vulnerability scan (T1595.002)

**Who is who:** the scanner is the lab's `generator` service (nmap 7.93); the victim is the `victim` service (nginx 1.27 on TCP 80). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant N as Scanner (nmap)
  participant V as Web server (nginx)
  N->>V: SYN to ports 1-1024
  V-->>N: RST (closed) or SYN-ACK (80)
  N->>V: -sV probes on 80: GET / HTTP/1.0, OPTIONS, GET /nice%20ports%2C/Tri%6Eity.txt%2ebak
  N->>V: NSE vuln scripts: GET /nmaplowercheck..., User-Agent Nmap Scripting Engine
  V-->>N: 200 / 404
```

A vulnerability scan first finds open ports, then identifies the software on each (version detection) and runs checks for known flaws. nmap's -sV sends fixed probe strings from nmap-service-probes (the FourOhFourRequest probe asks for /nice%20ports%2C/Tri%6Eity.txt%2ebak), and every NSE HTTP script uses nselib/http.lua, whose default User-Agent is "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)" and whose 404 check asks for /nmaplowercheck<time>, /NmapUpperCheck<time> and /Nmap/folder/check<time>. A detector keys on those strings and on one source touching many ports in seconds.

## attack.pcap

```mermaid
sequenceDiagram
  participant N as generator (nmap)
  participant V as victim (nginx)
  N->>V: 1024 SYN probes
  N->>V: -sV probes and NSE vuln requests on 80
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as generator (curl, Firefox UA)
  participant V as victim (nginx)
  C->>V: GET /, GET /favicon.ico x3, HEAD /, GET /50x.html
```

## References

- [T1595.002 Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/)
- [nmap nselib/http.lua](https://github.com/nmap/nmap/blob/master/nselib/http.lua)
- [nmap-service-probes](https://github.com/nmap/nmap/blob/master/nmap-service-probes)
