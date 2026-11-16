# Research — T1110.001 SSH Brute Force Detection

## ATT&CK Reference
- **T1110.001** — Password Guessing: Credential Stuffing
- Sub-technique of T1110 (Brute Force)
- Adversaries attempt to crack passwords by trying large numbers of common passwords/credentials

## Network-Observable Indicators

### Indicator 1: Multiple SSH Connections
- **Observable**: TCP SYN packets to port 22 from the same source IP to the same destination IP
- **Source**: ATT&CK T1110.001, MITRE documentation
- **Pattern**: Rapid successive new connections (different source ports) to the same SSH server

### Indicator 2: SSH Handshake Completion
- **Observable**: Full SSH protocol negotiation (SSH-2.0 banner exchange, key exchange)
- **Source**: RFC 4253 (SSH Protocol Architecture), pcap analysis
- **Pattern**: Each connection completes at least the SSH banner exchange before being dropped/continued

### Indicator 3: Time Window
- **Observable**: Connections occur within a short time window (seconds)
- **Source**: pcap analysis — 6 connections in ~9 seconds in attack pcap
- **Pattern**: Automated tools open connections rapidly, unlike human-administered sessions

### Indicator 4: Same Source IP
- **Observable**: All connections originate from the same source IP
- **Source**: pcap analysis, ATT&CK T1110.001
- **Pattern**: Single attacker IP cycling through credentials

## Evidence Plan
- **Attack evidence**: `check/pcap/1.ssh_brute.pcap` — 6 SSH connections from 192.168.0.59 to 192.168.0.101:22 within 9 seconds
- **Benign evidence**: `check/pcap/2.ssh.pcap` — 1 normal SSH connection from 10.0.2.15 to 192.168.0.101:22
- **Detection approach**: Detect 4+ SSH connections (SYN to port 22) from same src to same dst within 10 seconds

## DPI Attribute Mapping
- `tcp.flags` — to detect SYN packets (flags == 2)
- `tcp.dest_port` — to filter port 22
- `ip.src` / `ip.dst` — to correlate same source/destination
- Time-based comparison via `meta.utime` or window-based detection
