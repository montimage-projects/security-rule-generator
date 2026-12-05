# Mission: SSH session on non-standard TCP port 2200 (attack) vs the same SSH sessions on port 22 (benign), for a Snort 3 rule
- Scope: SSH served on a non-standard port (T1571), OpenSSH server and client
- Consumer: snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- Protocol: SSH over TCP 2200 (attack) and TCP 22 (benign)
- Standards: T1571 Non-Standard Port (attack.mitre.org/techniques/T1571/, fetched 2026-12-05)
- Method: ATT&CK T1571 (adversaries use a protocol on a non-standard port, e.g. SSH on a high port) → three password-authenticated OpenSSH sessions to sshd -p 2200
- Tool modes: ssh = password session on custom port (-p 2200) — ssh(1); key auth — not traced: same wire signal (identification string), only auth method differs
- Traces: attack.pcap — ssh -p 2200: 3 SSH sessions, client and server identification strings on TCP 2200; rule 1091219: client "SSH-" banner to a port other than 22; fires
- Traces: benign.pcap — ssh -p 22: the same 3 sessions on TCP 22; rule 1091219 stays silent
- Generator: lab — the real tool runs in a lab container (real stack timing and framing)
- Server/client: snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- Destination: this lab directory (named by the caller); traces consumed in place
- Out of scope: SSH on other non-standard ports (rule is port-agnostic except 22), SSH tunnelling inside the session

## Log
- 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap
