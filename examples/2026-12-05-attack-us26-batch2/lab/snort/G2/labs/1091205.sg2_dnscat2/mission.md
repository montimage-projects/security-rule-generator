# Mission: dnscat2 DNS tunnel C2 in domain and direct modes (attack) vs ordinary DNS lookups (benign), for Snort 3 rules
- Scope: DNS tunnelling C2 with dnscat2 (T1071.004); dnscat2 0.07 server and C client
- Consumer: snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- Protocol: DNS over UDP 53
- Standards: T1071.004 Application Layer Protocol: DNS (attack.mitre.org/techniques/T1071/004/, fetched 2026-12-05)
- Method: ATT&CK T1071.004 + dnscat2 README (github.com/iagox86/dnscat2: domain mode vs direct "dnscat." mode) → dnscat2 0.07 client --exec session to the Kali dnscat2 server
- Tool modes: dnscat2 = domain mode (--dns domain=...) — README; direct mode (no domain, dnscat. prefix) — README; DNS types TXT/CNAME/MX default — README; A/AAAA only (--dns type=) — not traced: rule 1091206 does not depend on the type
- Traces: attack.pcap — domain mode: hex-encoded queries <hex>.updates.example.net; rule 1091206 (hex label burst) fires
- Traces: attack-plain.pcap — domain mode, --no-encryption with a --security=open server: session established, exec output (/etc/passwd) and 18-hex-digit MSG polls; rule 1091206 fires
- Traces: attack-direct.pcap — direct mode: dnscat.<hex> queries; rule 1091205 (dnscat. prefix) fires
- Traces: benign.pcap — 30+ ordinary lookups incl. 3 hex-hash lookups; rules 1091205/1091206 stay silent
- Generator: lab — the real tool runs in a lab container (real stack timing and framing)
- Server/client: snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- Destination: this lab directory (named by the caller); traces consumed in place
- Out of scope: DNS over TCP, DoH

## Log
- 2026-12-05: add attack-plain (the encrypted runs only show SYN retransmissions: the Kali 0.07 server answers NXDOMAIN to encrypted sessions under Ruby 3) → attack-plain.pcap
- 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, attack-direct.pcap, benign.pcap
