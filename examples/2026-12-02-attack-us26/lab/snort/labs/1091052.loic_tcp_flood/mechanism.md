# Mechanism: LOIC TCP flood (XXPFlooder, TCP mode)

**Who is who:** the attacker (or client) is the lab `generator` service, running loic_tcp.py (a stdlib re-implementation of LOIC's TCP flood loop) or an ordinary HTTP client; the victim is the `victim` service, nginx 1.27 on port 80. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, LOIC loop)
  participant V as Victim (nginx)
  loop 10 threads
    A->>V: connect
    loop 150 sends, 1 ms apart
      A->>V: message (no HTTP framing)
    end
  end
```

LOIC's TCP mode (XXPFlooder.cs) is a data flood on established connections, not a SYN flood: each thread connects and pushes the configured message (default "U dun goofed") again and again. A detector keys on the default message, or, for any message, on connections to a web port whose first data is not an HTTP request. On port 80 Snort 3 hands the stream to http_inspect, which reassembles it, so per-segment counts are not visible to rules (feasibility finding).

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as Victim
  loop 10 connections x 150 sends
    A->>V: U dun goofed
  end
```

Real capture. Rules 1091052 and 1091053 fire.

## attack-custom.pcap

```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as Victim
  loop 10 connections x 150 sends
    A->>V: custom message + 6 random letters
  end
```

Real capture. Rule 1091053 fires, rule 1091052 stays silent (message changed).

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant V as Server
  C->>V: 3 keep-alive page loads
  loop 8 times
    C->>V: POST header block, then a small JSON body in its own segment
  end
  C->>V: 10 curl-style GETs
```

Real capture. Rules 1091052 and 1091053 stay silent.

## References
- [NewEraCracker/LOIC src/XXPFlooder.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/XXPFlooder.cs) — TCP/UDP flood loop
- [NewEraCracker/LOIC src/frmMain.Designer.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/frmMain.Designer.cs) — default message, port and threads
- [RFC 9112 section 3](https://www.rfc-editor.org/rfc/rfc9112#section-3) — an HTTP/1.1 request starts with a request line
- [MITRE ATT&CK T1498.001](https://attack.mitre.org/techniques/T1498/001/) — Direct Network Flood
- [CAPEC-482](https://capec.mitre.org/data/definitions/482.html) — TCP Flood
