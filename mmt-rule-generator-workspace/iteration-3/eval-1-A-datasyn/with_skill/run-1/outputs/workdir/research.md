# Research: TCP SYN with Payload Detection

## Attack Description
TCP SYN packets with payload data is a well-known technique used for:
1. **OS fingerprinting** (Nmap uses this to identify target OS by how it handles SYN+data)
2. **IDS evasion** — many IDS systems only inspect payload on completed TCP connections (after 3-way handshake), so SYN+data bypasses deep inspection
3. **Early data injection** — some implementations accept data before handshake completes

## Network-Observable Indicators
1. **Protocol**: TCP (port-independent)
2. **TCP Flags**: SYN only (0x02), no ACK
3. **TCP Payload Length**: > 0 (non-zero tcp.len)
4. **Direction**: Any (both directions)

## Attack Variants
- SYN with arbitrary payload (any byte pattern)
- SYN with specific payloads (shellcode, exploit strings)
- SYN with payload on non-standard ports

## Evidence Plan
- **Evidence pcap**: `check/pcap/13.data_in_SYN.pcap` — SYN with 19 bytes of 'A' (0x41) payload
- **Benign pcap**: Need a normal TCP SYN pcap (tcp.len == 0 on SYN)

## Source References
- Nmap SYN scan/fingerprinting documentation
- Classic IDS evasion technique (McDonald & Kasdan, 2003)
- RFC 793: SYN flag should not carry data in normal operation
