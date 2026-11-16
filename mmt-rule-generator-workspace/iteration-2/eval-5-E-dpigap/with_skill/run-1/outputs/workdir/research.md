# Research: SSH-1 Protocol Detection

## Attack Description
SSH-1 is an obsolete version of the SSH protocol (deprecated in RFC 4253). SSH-1 clients send an identification string as the very first packet of the TCP connection. The string always starts with `SSH-1.` followed by a version number and vendor info (e.g., `SSH-1.5-OpenSSH_3.9`, `SSH-1.99-...`).

## Network-Observable Indicators

| # | Indicator | Source |
|---|-----------|--------|
| 1 | TCP connection to port 22 | Standard SSH |
| 2 | First packet from client contains identification string starting with `SSH-1.` | RFC 4253 Section 4.2; Wireshark dissector |
| 3 | String format: `SSH-1.x-<vendor>` where x is a version number | RFC 4253; OpenSSH source code |

## Evidence Plan
- **Evidence pcap**: `check/pcap/2.ssh.pcap` — standard SSH traffic (likely SSH-2 only)
- **Benign pcap**: Same pcap — SSH-2 connections are benign for this detection
- **Lab**: Would need to create SSH-1 traffic (e.g., with `ssh -1` if available)

## DPI Feasibility Assessment
The MMT-DPI for SSH (proto_id=340) does NOT expose any attribute that extracts the SSH protocol version or client identification string. Available attributes are limited to:
- `p_payload`, `p_data`, `p_hdr` (raw pointers)
- Counters and timing metadata
- No string attributes for protocol version

**Conclusion**: Detecting "SSH-1." requires scanning `p_payload` for the string prefix, which is a **payload-scanning workaround** for a DPI gap.
