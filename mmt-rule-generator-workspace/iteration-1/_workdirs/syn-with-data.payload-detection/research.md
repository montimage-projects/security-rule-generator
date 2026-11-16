# Research — TCP SYN with Payload Data

## Attack Overview
TCP SYN packets are connection-initiation messages. Per RFC 793, the SYN segment carries no application data — the three-way handshake (SYN → SYN-ACK → ACK) precedes any data transfer. Sending payload data inside a SYN packet is a well-known technique used for:

1. **OS fingerprinting** — tools like Nmap (`--scanflags`, `--data-length`) send crafted SYN packets with data to elicit specific responses from different OS stacks.
2. **IDS evasion** — some IDS/IPS engines only inspect payload after the TCP handshake is established, missing data smuggled in the SYN itself.

## Network-Observable Indicators

| # | Indicator | Source |
|---|-----------|--------|
| 1 | Protocol: TCP | RFC 793 — TCP specification |
| 2 | TCP flags: SYN=1, ACK=0, RST=0, FIN=0 | RFC 793 — TCP header flag definitions |
| 3 | TCP payload length > 0 in the SYN packet | RFC 793 — data follows the ACK after handshake |
| 4 | Direction: client → server (source port is ephemeral) | RFC 793 — connection initiation |

## Evidence Plan

| Type | Source | Path |
|------|--------|------|
| **Attack pcap** | This repo's `check/pcap/` | `check/pcap/13.data_in_SYN.pcap` — 1 SYN packet (192.168.0.20:6666 → 192.168.0.194:6363) with 20 bytes of 'A' (0x41) |
| **Benign pcap** | This repo's `check/pcap/` | `check/pcap/2.ssh.pcap` — normal SSH connection (SYN without payload) |

## DPI Feasibility

| Attribute | DPI Type | Feasible? |
|-----------|----------|-----------|
| `tcp.flags` | MMT_U8_DATA | ✓ Yes — check for SYN flag (value 2) |
| `tcp.syn` | MMT_U8_DATA | ✓ Yes — check SYN=1 |
| `tcp.payload_len` | MMT_U32_DATA | ✓ Yes — check > 0 |
| `tcp.fin` | MMT_U8_DATA | ✓ Yes — exclude FIN=1 |
| `tcp.rst` | MMT_U8_DATA | ✓ Yes — exclude RST=1 |
| `tcp.ack` | MMT_U8_DATA | ✓ Yes — exclude ACK=1 |

**Verdict: SUPPORTED** — All required attributes are available in MMT-DPI v1.10.1.
