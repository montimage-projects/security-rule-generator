# Mechanism: LOIC HTTP flood (HTTPFlooder)

**Who is who:** the attacker (or client) is the lab `generator` service, running loic_http.py (a stdlib re-implementation of LOIC's HTTP flood loop) or a browser-like client; the victim is the `victim` service, nginx 1.27 serving a short static page on port 80. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, LOIC loop)
  participant V as Victim (nginx)
  loop 10 threads, 30 times each
    A->>V: SYN, handshake
    A->>V: GET / with Host, User-Agent, Accept only
    V-->>A: 200 OK, first 128 bytes read
    A->>V: close
  end
```

LOIC's HTTP mode (HTTPFlooder.cs) opens a new TCP connection for every request, sends a request built by Functions.RandomHttpHeader and drops the connection after reading at most 128 bytes, in 10 threads with a 1 ms pause. A detector keys on the unusual header block (a browser User-Agent with none of the headers a browser adds) and on the rate of new connections from one source. This lab runs the same loop in Python against nginx; LOIC itself (a Windows GUI) is not run, so the exact rate of a real LOIC is not reproduced.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as Victim
  loop 300 connections in about 1 s
    A->>V: GET / (Firefox 36-46 User-Agent, Accept */*)
    V-->>A: 200
  end
```

Real capture. Rules 1091050 and 1091051 fire.

## attack-v2010.pcap

```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as Victim
  loop 300 connections in about 1 s
    A->>V: GET / (MSIE 6.0 User-Agent, no Accept)
    V-->>A: 200
  end
```

Older LOIC header generation. Real capture. Rules 1091050 and 1091051 fire.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant V as Server
  loop 3 page loads on 2 keep-alive connections
    C->>V: GET objects with full browser headers
    V-->>C: 200
  end
  loop 5 times
    C->>V: curl-style GET, then python-requests-style GET
  end
```

Real capture. Rules 1091050 and 1091051 stay silent: browser headers are complete, curl does not claim to be Firefox, and at most 3 new connections per second.

## References
- [NewEraCracker/LOIC src/HTTPFlooder.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/HTTPFlooder.cs) — the flood loop
- [NewEraCracker/LOIC src/Functions.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/Functions.cs) — RandomHttpHeader and RandomUserAgent
- [LOIC HTTPFlooder.cs at e1bca74cae](https://github.com/NewEraCracker/LOIC/blob/e1bca74cae/src/HTTPFlooder.cs) — older header generation
- [MITRE ATT&CK T1498.001](https://attack.mitre.org/techniques/T1498/001/) — Network Denial of Service: Direct Network Flood
- [CAPEC-488](https://capec.mitre.org/data/definitions/488.html) — HTTP Flood
