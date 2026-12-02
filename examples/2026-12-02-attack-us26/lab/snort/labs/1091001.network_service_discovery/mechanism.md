# Mechanism: Network service discovery: nmap SYN and version scan, then rsh attempts

**Who is who:** the attacker (or client) is the lab `generator` service, running nmap and an rsh client (rsh-redone) or an ordinary HTTP client; the victim is the `victim` service, a Debian host with python3 http.server on 80 and in.rshd on 514 (openbsd-inetd). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, nmap + rsh)
  participant V as Victim (Debian, http.server + in.rshd)
  loop ports 1-1024
    A->>V: SYN, window 1024, MSS only
    alt port closed
      V-->>A: RST/ACK, seq 0
    else port open
      V-->>A: SYN/ACK
    end
  end
  A->>V: version probes to 80 and 514
  loop 4 user names
    A->>V: rsh request from a privileged port
    V-->>A: Permission denied
  end
```

A SYN scan sends one raw SYN per port; nmap builds its probes with window 1024 and only an MSS option (tcpip.cc, nmap.h). Each closed port answers with RST/ACK and sequence number 0 (RFC 9293 3.10.7.1), so the scanner receives a burst of resets. After finding rsh open, the attacker tries BSD rsh logins (rshd(8): privileged source port, NUL-terminated stderr port, local user, remote user, command). A detector keys on the window-1024 SYN rate, the reset burst, and on any rsh request.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as Victim
  A->>V: 1024 SYN probes in about 1 s
  V-->>A: about 1000 RST/ACK
  A->>V: version scan of 80 and 514
  A->>V: 4 rsh requests (root, admin, oracle, test)
```

Real capture. Rules 1091001, 1091002 and 1091003 fire.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant V as Server
  loop 10 times
    C->>V: GET /index.html
  end
  loop 3 times, 1 s apart
    C->>V: connect to closed port 8081
    V-->>C: RST/ACK
  end
```

Real capture. Rules 1091001-1091003 stay silent.

## References
- [nmap reference guide: port scanning techniques](https://nmap.org/book/man-port-scanning-techniques.html) — SYN scan and closed-port resets
- [nmap tcpip.cc](https://github.com/nmap/nmap/blob/master/tcpip.cc) — raw probe window 1024
- [RFC 9293 section 3.10.7.1](https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1) — reset with SEQ=0 from a CLOSED port
- [FreeBSD rshd(8)](https://man.freebsd.org/cgi/man.cgi?query=rshd&sektion=8) — rsh request format
- [MITRE ATT&CK T1046](https://attack.mitre.org/techniques/T1046/) — Network Service Discovery
- [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) — Port Scanning
