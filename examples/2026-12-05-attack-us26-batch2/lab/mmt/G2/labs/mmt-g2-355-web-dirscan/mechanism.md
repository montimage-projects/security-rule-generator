# Mechanism: Web content discovery with dirb and gobuster (T1595.003)

**Who is who:** the scanner is the lab's `generator` service (dirb or gobuster); the victim is the `victim` service (nginx 1.27 on TCP 80). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant S as Scanner (dirb / gobuster)
  participant V as Web server (nginx)
  loop each word of the list
    S->>V: GET /<word>
    V-->>S: 404 Not Found (most), 200/301/403 (hits)
  end
```

Wordlist scanners request one path per word of a list and report the paths that do not answer 404. On a LAN they send hundreds of requests per second, so one server returns a long burst of 404 answers to one client. gobuster sends the default User-Agent gobuster/<version> (libgobuster DefaultUserAgent); dirb sends a fixed Internet Explorer 6 string, so only the 404 burst identifies it.

## dirb.pcap

```mermaid
sequenceDiagram
  participant S as generator (dirb)
  participant V as victim (nginx)
  S->>V: 959 GETs (small.txt)
  V-->>S: 404 for almost all
```

## gobuster.pcap

```mermaid
sequenceDiagram
  participant S as generator (gobuster, 10 threads)
  participant V as victim (nginx)
  S->>V: 959 GETs, User-Agent gobuster/x
  V-->>S: 404 for almost all
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as generator (curl, Chrome UA)
  participant V as victim (nginx)
  C->>V: 17 GETs over 5 s (6 answered 404)
```

## References

- [T1595.003 Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/)
- [gobuster libgobuster/helpers.go DefaultUserAgent](https://github.com/OJ/gobuster/blob/master/libgobuster/helpers.go)
