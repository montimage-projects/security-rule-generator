# Research: TCP SYN Packets with Payload Data Detection

## Attack Overview
TCP SYN packets with payload data is a well-known technique used for:
1. **OS Fingerprinting**: Tools like Nmap send SYN packets with crafted payloads to elicit specific responses from target OSes
2. **IDS Evasion**: Many IDS systems only inspect SYN packets for TCP handshake, missing payload content
3. **TCP Stack Testing**: Probing for specific TCP stack behaviors

## Observable Indicators

| Indicator | Protocol | Details | Source |
|-----------|----------|---------|--------|
| TCP Flags | TCP | SYN flag set (0x02), ACK flag NOT set | RFC 793 §3.1 |
| Payload Length | TCP | payload_len > 0 | RFC 793 §3.4 |
| IP Direction | IP | Any src/dst pair | Nmap documentation |

## Key Technical Points
- A pure SYN packet has TCP flags = 0x02 (SYN only)
- Normal SYN packets carry NO payload (payload_len = 0)
- SYN+ACK = 0x12, pure ACK = 0x10, FIN = 0x01, RST = 0x04
- Payload data in SYN violates RFC 793 expectations for connection initiation

## Evidence Plan
- **Evidence pcap**: `check/pcap/13.data_in_SYN.pcap` (exists in repo)
- **Lab pcap**: `check/pcap/13.datainSYN_lab.pcap` (exists in repo)
- Both pcaps contain SYN packets with payload data
