# Mission: DNS response spoofing by a dnschef resolver (attack) vs a dnsmasq resolver answering the same queries (benign), for a Snort 3 rule
- Scope: spoofed DNS answers from dnschef (T1565.002 / DNS spoofing), UDP 53
- Consumer: snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- Protocol: DNS over UDP 53
- Standards: T1565.002 Data Manipulation: Transmitted Data Manipulation (attack.mitre.org/techniques/T1565/002/, fetched 2026-12-05)
- Method: dnschef README (github.com/iphelix/dnschef: --fakeip answers every A query) → dnschef 0.4 --fakeip 192.0.2.66 queried with dig (with and without EDNS)
- Tool modes: dnschef = --fakeip (all A queries) — README; --fakedomains/--truedomains (selected names) — not traced: same answer encoding; AAAA/MX fakes — not traced: rule keys on A answers
- Traces: attack.pcap — dnschef: 10 A answers 192.0.2.66, AA+RA set, TTL 0; rule 1091217 fires
- Traces: benign.pcap — dnsmasq: the same 10 queries answered 192.0.2.20; rule 1091217 stays silent (see Uncertainty: dnsmasq local-ttl 0)
- Generator: lab — the real tool runs in a lab container (real stack timing and framing)
- Server/client: snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- Destination: this lab directory (named by the caller); traces consumed in place
- Out of scope: ARP/DHCP-based redirection; DNS over TCP

## Log
- 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap
