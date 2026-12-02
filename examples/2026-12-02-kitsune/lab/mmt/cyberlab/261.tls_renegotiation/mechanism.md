# Mechanism: TLS renegotiation DoS

**Who is who:** the attacker is the lab's `generator` service (openssl s_client); the victim is the `victim` service (openssl s_server on 443, TLSv1). Addresses change per run: each `out/<trace>.md` lists them.

```mermaid
sequenceDiagram
  participant A as Attacker (s_client)
  participant V as Victim (s_server :443)
  A->>V: ClientHello (record type 22)
  V-->>A: ServerHello, Certificate, ServerHelloDone
  A->>V: ClientKeyExchange, ChangeCipherSpec, Finished
  loop 30 renegotiations
    A->>V: encrypted ClientHello (record type 22)
    V-->>A: encrypted handshake (RSA private-key work on the server)
    A->>V: encrypted ClientKeyExchange, CCS, Finished
  end
```

A full handshake costs the server far more CPU than the client. THC-SSL-DOS opens a connection and calls SSL_renegotiate in a loop, so one TCP connection carries handshake after handshake. The handshake messages are encrypted after the first one, but each TLS record header (content type 22, version, length) stays in clear text at the start of the segment, which is what a detector counts.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as Victim
  A->>V: initial handshake
  loop 30 times, 100 ms apart
    A->>V: renegotiation handshake records (type 22)
    V-->>A: handshake records (type 22)
  end
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (s_client)
  participant V as Victim
  loop 3 sessions
    C->>V: one handshake
    C->>V: application data (type 23)
  end
```

## References
- https://www.rfc-editor.org/rfc/rfc5746
- https://github.com/azet/thc-tls-dos (THC-SSL-DOS source: SSL_renegotiate loop)
- https://www.cve.org/CVERecord?id=CVE-2011-1473

