# Mission: an SSH session on TCP 2200 instead of 22, plus the same session on 22 as benign
- Scope: SSH on a non-standard port (OpenSSH), for an mmt-security rule
- Consumer: mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rule 352
- Protocol: SSH over TCP 2200 (attack), TCP 22 (benign)
- Standards: T1571 Non-Standard Port (attack.mitre.org, fetched 2026-12-05)
- Method: T1571: a protocol on a port not associated with it → OpenSSH on 2200
- Tool modes: ssh = client session on -p 2200 — OpenSSH ssh(1)
- Traces: attack.pcap — ssh -p 2200: two sessions, both banners on TCP 2200; rule 352: SSH banner with neither port 22; fires
- Traces: benign.pcap — ssh -p 22: the same two sessions on TCP 22; rule 352 stays silent
- Generator: lab — real OpenSSH client and server
- Server/client: OpenSSH 9.2 (Debian 12 packages) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
- Destination: this directory (writer work dir on the DGX)
- Out of scope: SSH tunnelling, port forwarding

## Log
- 2026-12-05: issue #91 batch 2 → attack.pcap, benign.pcap
