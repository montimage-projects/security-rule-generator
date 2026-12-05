# Mission: Port knocking with the knock client against knockd (attack) vs web/API/SSH use of the same host (benign), for a Snort 3 rule
- Scope: TCP port knocking (T1205.001) with knockd 0.8 default sequences
- Consumer: snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- Protocol: TCP (knock ports 7000/8000/9000, 12345/54321/24680/13579; SSH 22)
- Standards: T1205.001 Traffic Signaling: Port Knocking (attack.mitre.org/techniques/T1205/001/, fetched 2026-12-05)
- Method: knockd(1) and the packaged /etc/knockd.conf sequences → knock 0.8 client hits openSSH, closeSSH and openHTTPS sequences
- Tool modes: knock = TCP SYN sequence — knock(1); UDP knocks (-u) — not traced: rule is TCP; custom sequences — not traced: unknowable
- Traces: attack.pcap — knock 7000 8000 9000 / 9000 8000 7000 / 12345 54321 24680 13579; rule 1091209 fires
- Traces: benign.pcap — 6 web connections to 8000, 1 to 9000, SSH check; rule 1091209 stays silent
- Generator: lab — the real tool runs in a lab container (real stack timing and framing)
- Server/client: snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- Destination: this lab directory (named by the caller); traces consumed in place
- Out of scope: single-packet authorization (fwknop), custom knock sequences

## Log
- 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap
