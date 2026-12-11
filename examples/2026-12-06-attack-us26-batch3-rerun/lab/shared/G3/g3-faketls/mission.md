# Mission: g3-faketls

Goal: a FakeTLS C2 trace (traffic that mimics a TLS 1.3 session but is not real TLS) and a real-TLS
benign trace, for T1001.003 detection testing.
Scope: TCP 443 on an internal, no-egress bridge. Reimplementation of raykaryshyn/FakeTLS wire bytes
(server.go/client.c @a8895ce19251b648d2e215c9b960f34e03f7be2a); the C2 shell is made INERT (no command executed). Issue #91 batch 3, G3.

Standards:
- T1001.003 Data Obfuscation: Protocol or Service Impersonation (MITRE ATT&CK) — FakeTLS
Method: reproduce the documented FakeTLS wire framing: ClientHello record 16 03 01 with SNI; a
ServerHello whose 32-byte random, session_id and key_share are random-filled (per server.go rand.Read)
but lead to no real key agreement; ChangeCipherSpec; and
application_data records 17 03 03 carrying RC4(key=79e10a5d...) data. Markers are readable without
decryption (record/handshake bytes). Benign: a real TLS 1.2 session to the same server.

Tool modes / Traces:
- attack.pcap — FakeTLS session: random-filled handshake (no real key exchange), app_data 17 03 03, inert RC4 shell.
- benign.pcap — real TLS 1.2 to www.example.com (normal HTTPS).

Generator: lab (python:3.12-slim stdlib, raw sockets for FakeTLS / ssl for benign).
Server/client: python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016; capture cyberlab/tools:local.

## Log
- 2026-12-06: created for issue #91 batch 3 G3.