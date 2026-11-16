# Research: SSH-1 Protocol Detection

## SSH-1 Protocol Overview

The SSH-1 protocol was the original version of the Secure Shell protocol, defined in [RFC 4253](https://datatracker.ietf.org/doc/html/rfc4253) (which obsoletes the original SSH-1 spec). SSH-1 has known security vulnerabilities and has been deprecated in favor of SSH-2.

### Client Identification String
The SSH client identification string is the first line sent by the client after TCP connection establishment. It follows the format:
```
SSH-1.x-ProductVersion
```
Examples:
- `SSH-1.5-OpenSSH_3.6.1p2`
- `SSH-1.5-SSH Secure Shell 3.2.9`
- `SSH-1.99-OpenSSH_8.9` (backward compatibility mode)

The key indicator is the prefix `SSH-1.` which distinguishes SSH-1 clients from SSH-2 clients (which start with `SSH-2.`).

## Network-Observable Indicators

| # | Indicator | Source |
|---|-----------|--------|
| 1 | Protocol: SSH (TCP port 22) | RFC 4253, IANA service name registry |
| 2 | Direction: Client → Server (outbound) | SSH protocol spec |
| 3 | Packet: First packet after TCP handshake | SSH protocol spec §4.2 |
| 4 | Content: Client identification string starting with `SSH-1.` | SSH protocol spec §4.2 |
| 5 | Timing: Must be the first SSH packet in the flow | SSH protocol spec §4.2 |

## Evidence Plan

### Evidence PCAP
No pre-existing evidence pcap was found in the repository for SSH-1 traffic. The existing SSH rules (1.ssh.xml for brute force) use generic SSH traffic, not SSH-1 specific traffic.

### Benign PCAP
The existing SSH traffic in `check/pcap/1.ssh.pcap` and `check/pcap/2.ssh.pcap` contains SSH-2 traffic (the default for modern OpenSSH), which is benign for this detection rule.

### Lab Traffic
Lab traffic could be generated using an SSH client configured for SSH-1 (e.g., `ssh -1` flag on older clients), but this requires specific tooling.

### Conclusion
Without a pre-existing evidence pcap containing SSH-1 traffic, the evidence plan relies on the DPI feasibility check to determine if the indicator is extractable. If the DPI cannot extract the SSH client version, this becomes a GAP per the user's instructions.
