# Mission: Shared benign office-traffic trace for every snort-G2 rule (false-positive evidence)
- Scope: benign mixed traffic (web, DNS, SSH, FTP, ICMP) between one workstation and one office server; used as extra --benign for all G2 rules
- Consumer: snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- Protocol: HTTP 80/8000, DNS UDP 53, SSH 22, FTP 21, ICMP
- Standards: none — benign traffic, not an attack
- Method: none (benign protocol use with stock clients) → curl, dig, ssh, ping against nginx, dnsmasq, sshd, pyftpdlib
- Traces: mix.pcap — browsing with 404s, 30+ DNS lookups (EDNS and not), SSH session on 22, FTP upload/download, pings; every G2 rule stays silent
- Generator: lab — real clients and servers give real stacks and timing
- Server/client: snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- Destination: this lab directory (named by the caller); traces consumed in place
- Out of scope: attack traffic; the cyberlab benign-noise scenarios (13 containers, above the 3-container limit for this writer)

## Log
- 2026-12-05: snort-G2 batch-2 writer request → mix.pcap
