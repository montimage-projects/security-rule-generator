# Mission: DNS reflection/amplification lab captures for Suricata detection
- Scope: dnsdrdos spoofed-source DNS query flood against a dnsmasq resolver that reflects responses at a victim, on a TEST-NET /27; T1498.002 Reflection Amplification.
- Consumer: security-rule-generator Suricata rules; test_rule.sh + suricata.sh probe dns.
- Protocol: DNS over UDP 53 (cleartext).
- Standards: ATT&CK T1498.002 Reflection Amplification (chosen by description); CWE-406; CAPEC-486.
- Method: dnsdrdos (Seabreg, pinned) spoofs the victim as source, sends ~400 A queries for google.com to the resolver; dnsmasq 2.90 answers to the spoofed victim. Spoofing confined to the lab /27. Benign: ordinary lookups from a real client.
- Tool modes: dnsdrdos flood traced.
- Traces: attack.pcap - query flood + reflected responses at the victim; benign.pcap - ordinary lookups.
- Generator: lab - real dnsdrdos raw packets + real dnsmasq resolver.
- Server/client: g1suri-dnsmasq (dnsmasq 2.90) reflector; python victim sink; g1suri-dosgen generator (dnsdrdos).
- Stand-ins: 198.51.100.2 resolver, 198.51.100.3 attacker, 198.51.100.4 spoofed victim.
- Destination: skills repo labs/ (sid 1092104).
- Out of scope: real public resolvers, egress, non-lab targets, tuning on eval captures.

## Log
- 2026-12-05: DNS reflection for suricata-G1 (issue #91 batch 2)
