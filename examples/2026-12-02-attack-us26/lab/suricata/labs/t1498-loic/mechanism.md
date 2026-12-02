# Mechanism

Who is who:
- generator: the LOIC attacker (one host, 10 threads)
- victim: nginx web server on port 80

LOIC floods a server from the attacker's host. In HTTP mode each thread opens a TCP connection, sends one short GET with a minimal header set, reads part of the reply, closes, and starts again. In TCP mode each thread opens a connection and sends a fixed message ("U dun goofed" by default) again and again with Nagle off, so every send is its own small segment, until the server closes the connection; then it reconnects.

```mermaid
sequenceDiagram
  participant G as generator (LOIC)
  participant V as victim (nginx)
  loop HTTP mode, per request
    G->>V: SYN / handshake
    G->>V: GET / (Host, User-Agent, Accept)
    V-->>G: 200 ok
  end
  loop TCP mode, per connection
    G->>V: "U dun goofed" (x hundreds, small segments)
    V-->>G: 400 / close
  end
```

## attack-http.pcap

600 requests, current LOIC header format.

```mermaid
flowchart LR
  L[LOIC x10 threads] -->|600 x new conn + GET| V[victim]
```

## attack-http-legacy.pcap

300 requests, legacy LOIC header format (MSIE 6 User-Agent, random path).

```mermaid
flowchart LR
  L[LOIC legacy] -->|300 x new conn + GET /RANDOM| V[victim]
```

## attack-tcp.pcap

3000 sends of the default message on 10 reconnecting connections.

```mermaid
flowchart LR
  L[LOIC TCP x10] -->|U dun goofed x3000| V[victim]
```

## attack-tcp-random.pcap

The same with 6 random capitals appended to each send.

```mermaid
flowchart LR
  L[LOIC TCP random] -->|U dun goofedABCDEF x3000| V[victim]
```

## benign.pcap

Normal web use, a 1/s poller with curl's header set, an interactive session, an upload.

```mermaid
flowchart LR
  U[users] -->|page loads, /health x15, 40 keystrokes, 200 kB POST| V[victim]
```

## References
- T1498.001 Direct Network Flood: https://attack.mitre.org/techniques/T1498/001/
- CAPEC-482 TCP Flood: https://capec.mitre.org/data/definitions/482.html
- CAPEC-125 Flooding: https://capec.mitre.org/data/definitions/125.html
- LOIC source: https://github.com/NewEraCracker/LOIC (src/HTTPFlooder.cs, src/XXPFlooder.cs, src/Functions.cs, src/frmMain.cs)
