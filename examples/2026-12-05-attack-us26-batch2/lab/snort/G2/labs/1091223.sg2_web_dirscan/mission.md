# Mission: Web content discovery with dirb and gobuster against nginx (attack) vs browser-like page views (benign), for Snort 3 rules
- Scope: web application / directory brute-force scanning (T1595.003) over HTTP; nginx
- Consumer: snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- Protocol: HTTP over TCP 80
- Standards: T1595.003 Active Scanning: Wordlist Scanning (attack.mitre.org/techniques/T1595/003/, fetched 2026-12-05)
- Method: ATT&CK T1595.003 (wordlist scanning of web content, tools Dirb, GoBuster named on the page) → dirb 2.22 and gobuster 3.8.2 dir mode with the dirb common.txt wordlist
- Tool modes: dirb = default wordlist, -r non-recursive — dirb(1); dirb recursive — not traced: same request shape, more of it; gobuster = dir mode — gobuster README; gobuster dns/vhost/s3 modes — not traced: other technique shapes
- Traces: attack-dirb.pcap — dirb: ~4614 GETs, mostly 404; rules 1091223 (dirb UA+probe) / 1091224 (404 burst); fire
- Traces: attack-gobuster.pcap — gobuster dir: ~4614 GETs with User-Agent gobuster/3.8.2; rules 1091225 (UA) / 1091224 (404 burst); fire
- Traces: benign.pcap — page views with two 404; all stay silent
- Generator: lab — the real tool runs in a lab container (real stack timing and framing)
- Server/client: snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- Destination: this lab directory (named by the caller); traces consumed in place
- Out of scope: TLS scans, recursive scans

## Log
- 2026-12-05: snort-G2 batch-2 writer request → attack-dirb.pcap, attack-gobuster.pcap, benign.pcap
