# Mechanism — dns

Who is who: 198.51.100.130 = lab server (victim: OpenSSH/Dropbear, vsftpd or the Metasploit FTP reimplementation, tftpd-hpa, snmpd, BIND 9, HTTP 80/8080 or netcat 8080); 198.51.100.140 = client/attacker (generator).

Fast-flux DNS for a C2 name (low TTL, rotating A set) from a real BIND 9 server, plus normal lookups with normal TTLs.

```mermaid
sequenceDiagram
  participant G as generator 198.51.100.140
  participant V as victim 198.51.100.130
  G->>V: DNS over UDP 53 requests (mode-specific, see below)
  V-->>G: real server replies
```

Method: BIND 9 authoritative for flux.invalid; the server replaces the 5-address A set of www.flux.invalid every 2 s by local dynamic update (TTL 30); dig queries once a second. The Metasploit C2 session that would follow is not produced (the answers are TEST-NET-3 documentation addresses no lab host holds).

## dns-fastflux.pcap

15 A queries for www.flux.invalid, each answer 5 A records TTL 30, the set rotating every 2 s.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: dns-fastflux
  V-->>G: replies
```

## dns-benign.pcap

5 rounds of www.corp.invalid A (TTL 3600), corp.invalid MX, intranet.corp.invalid A (TTL 86400).

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: dns-benign
  V-->>G: replies
```

## References

- T1568.001: https://attack.mitre.org/techniques/T1568/001/
- T1568: https://attack.mitre.org/techniques/T1568/
- Metasploit Framework 6.4.0 (commit b461f08ba3814614508938451552cffc33ac3c68): https://github.com/rapid7/metasploit-framework/tree/6.4.0
