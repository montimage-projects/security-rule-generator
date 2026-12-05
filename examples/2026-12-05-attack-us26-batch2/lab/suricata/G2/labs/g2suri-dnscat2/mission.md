# Mission: dnscat2 (iagox86, 42f8d78) C client to Ruby server over DNS, domain and direct modes, vs normal lookups, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2)
- Scope: dnscat2 (iagox86, 42f8d78) C client to Ruby server over DNS, domain and direct modes, vs normal lookups; traces for suricata-rule-generator test_rule.sh
- Consumer: suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- Protocol: see docker-compose capture filter (udp port 53)
- Standards: T1071.004 Application Layer Protocol: DNS (attack.mitre.org/techniques/T1071/004/)
- Method: tool source and documentation fetched in this run → attack-domain.pcap: client with domain=c2.example.test, exec session, 25 s; attack-direct.pcap: no domain (dnscat. prefix), 25 s
- Tool modes: dnscat2 client = --dns domain=<d> (hex labels + domain) and --dns server=<ip> without domain (dnscat. prefix), types TXT/CNAME/MX (DEFAULT_TYPES) — client/tunnel_drivers/driver_dns.c
- Traces: attack-domain.pcap — see mechanism.md
- Traces: attack-direct.pcap — see mechanism.md
- Traces: benign.pcap — see mechanism.md
- Generator: lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- Server/client: g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- Destination: ~/experiments/attack-us26-b2/rulegen/suricata-G2/labs/g2suri-dnscat2 (named by the writer)
- Out of scope: dataset traffic; any other technique

## Log
- 2026-12-05: initial traces (attack-domain.pcap, attack-direct.pcap, benign.pcap)
