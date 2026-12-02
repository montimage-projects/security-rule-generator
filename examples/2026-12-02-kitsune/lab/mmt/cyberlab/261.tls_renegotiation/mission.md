# Mission: TLSv1 renegotiations repeated in one session against a TLS server, and normal TLS sessions to the same server, for MMT rule 261
- Scope: SSL/TLS client-initiated renegotiation DoS (THC-SSL-DOS behaviour) against an openssl s_server speaking TLSv1, for an mmt-security rule
- Consumer: mmt-rule-generator (Kitsune issue #89): test_rule.sh --attack/--benign for rule 261, probe_attrs.sh on tcp.p_payload tcp.payload_len
- Protocol: TLSv1 over TCP 443
- Traces: attack.pcap — one connection, initial handshake then 30 renegotiations (encrypted handshake records, content type 22); rule 261: 6 client handshake records in one connection within 10 s; fires
- Traces: benign.pcap — 3 TLSv1 sessions, each one handshake and one request; rule 261 stays silent
- Generator: lab — the rule counts real record framing per TCP segment, which a crafted trace would invent
- Server/client: alpine:3.20 + apk openssl (s_server as victim with -client_renegotiation, because OpenSSL 3 refuses client-initiated renegotiation by default while the older stacks THC-SSL-DOS targets accept it; s_client as generator; the R command calls SSL_renegotiate, the same call THC-SSL-DOS loops on)
- Destination: ~/experiments/kitsune/lab-mmt/cyberlab/261.tls_renegotiation (named by the requester); pcaps copied to lab/mmt/ of the example bundle
- Out of scope: the THC-SSL-DOS binary itself (not packaged; same OpenSSL call), TLS 1.3 (no renegotiation)

## Log
- 2026-12-02: Kitsune SSL Renegotiation rule 261 needs renegotiation traces → attack.pcap, benign.pcap

