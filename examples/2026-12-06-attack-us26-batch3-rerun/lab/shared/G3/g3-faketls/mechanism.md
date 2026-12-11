# Mechanism — g3-faketls (TLS impersonation vs real TLS)

## Who is who
- victim 198.51.100.64/27, python:3.12-slim — in attack mode a raw-socket FakeTLS server (reimplements
  raykaryshyn/FakeTLS server.go @a8895ce19251b648d2e215c9b960f34e03f7be2a); in benign mode a real TLS 1.2 ssl server. Executes nothing.
- generator python:3.12-slim — the FakeTLS victim/client (reimplements client.c) or a real TLS client.
- capture cyberlab/tools:local — tcpdump sidecar, out/<mode>.pcap, tcp port 443.

## How FakeTLS works (attack)
FakeTLS disguises a C2 channel as TLS 1.3 without doing real TLS: fixed, static handshake records and
RC4-obfuscated "application data". The hallmark is a ServerHello whose random/session_id/key_share are
random-filled with no real key agreement (so no usable session key is ever derived), and application_data
records that are RC4, not AES-GCM.

```mermaid
sequenceDiagram
  participant V as victim/client (FakeTLS)
  participant C as C2 server (FakeTLS)
  V->>C: ClientHello (16 03 01, byte-faithful to client.c; SNI = glibc-chosen name from client.c list)
  C-->>V: ServerHello (random-filled random/session/key, per server.go), CCS, 4x app_data (fake EE/Cert/CV/Fin)
  V->>C: CCS + fake Finished, then app_data 17 03 03 = RC4(inert command)
  C-->>V: app_data 17 03 03 = RC4("INERT-LAB: command not executed")
```

## Traces
- **attack.pcap (T1001.003)** — FakeTLS session; tshark dissects it as TLS1.3 but the ServerHello random
  is random with no key agreement and the app_data is RC4 (key 79e10a5d877d9ff75d122e1165ace325). The shell is INERT.
- **benign.pcap** — a real TLS 1.2 handshake and session to www.example.com.

## References
- T1001.003 https://attack.mitre.org/techniques/T1001/003/
- FakeTLS https://github.com/raykaryshyn/FakeTLS/blob/a8895ce19251b648d2e215c9b960f34e03f7be2a/server.go