# Attack Brief — T1110.001 SSH Password Brute Force

## Classification
- **ATT&CK ID**: T1110.001 (Password Guessing)
- **Technique**: Credential Stuffing / Brute Force
- **Target Protocol**: SSH (TCP port 22)

## Attack Description
Multiple SSH connection attempts from the same source IP to the same SSH server within a short time window. Each connection performs a full SSH handshake (key exchange + authentication attempt). The attacker cycles through username/password combinations across rapid successive connections.

## Decisions

| Question | Answer |
|---|---|
| Variant/Stage | Detect rapid successive SSH connections (handshakes) from the same source to the same destination — the connection pattern that precedes password guessing |
| Protocol/Port | SSH, TCP port 22 |
| Rule Type | ATTACK |
| Thresholds | 4+ SSH connections from same src to same dst within 10 seconds (proposed) |
| Authorizations | PR: YES (default). Issue if DPI gap: YES (default). |

## Evidence
- **Attack pcap**: `check/pcap/1.ssh_brute.pcap` — 6 SSH connections from 192.168.0.59 to 192.168.0.101:22 within ~9 seconds
- **Benign pcap**: `check/pcap/2.ssh.pcap` — 1 normal SSH connection from 10.0.2.15 to 192.168.0.101:22

## Assumptions (unattended run)
- ASSUMED: Threshold of 4+ connections in 10 seconds — reasonable for brute force, avoids false positives from normal multi-session admin use
- ASSUMED: Rule type ATTACK — we detect the attack pattern, not a security policy violation
- ASSUMED: PR filing authorized (default)
- ASSUMED: Issue filing if DPI gap authorized (default)
