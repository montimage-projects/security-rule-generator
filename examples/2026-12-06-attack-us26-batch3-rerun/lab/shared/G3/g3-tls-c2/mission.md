# Mission: g3-tls-c2

Goal: real TLS 1.2 traces for encrypted-C2 and cloud-exfil techniques, carrying a self-signed
server certificate (readable because TLS 1.2 is forced) and a per-mode SNI marker in the ClientHello.
Scope: TLS on TCP 443 to a Python stdlib ssl server on an internal, no-egress bridge. Reimplementation
lab (no attack-tool binaries). Issue #91 batch 3, group G3.

Standards:
- T1573.002 Encrypted Channel: Asymmetric Cryptography (MITRE ATT&CK) — Metasploit reverse_https / OpenSSL
- T1537 Transfer Data to Cloud Account (MITRE ATT&CK) — OneDrive
- T1567.002 Exfiltration Over Web Service: Exfiltration to Cloud Storage (MITRE ATT&CK) — Google Drive
Method: real TLS 1.2 handshake; markers checkable without decryption = ClientHello SNI, server
Certificate subject/issuer (self-signed), TLS record version. Encrypted application data is not read.

Tool modes / Traces:
- msf-tls.pcap        — T1573.002, C2 over TLS: no SNI, self-signed cert (subject==issuer CN=WIN-7PACILN5L1G).
- cloud-onedrive.pcap — T1537, SNI onedrive.live.com in the ClientHello.
- cloud-gdrive.pcap   — T1567.002, SNI www.googleapis.com in the ClientHello.
- benign.pcap         — normal TLS to www.example.com (a normal site); no cloud/C2 SNI.

Generator: lab (python:3.12-slim stdlib ssl client).
Server/client: victim python:3.12-slim@sha256:5b5fe805...; capture cyberlab/tools:local.
Limitation: all modes share one self-signed lab cert, so the cert is not a clean discriminator; the
clean, verified discriminators are the SNI strings. A real benign TLS to www.example.com would be CA-signed.

## Log
- 2026-12-06: created for issue #91 batch 3 G3.
