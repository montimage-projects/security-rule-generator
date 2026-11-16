# Brief: MMT Rule Generator

## User Request
Detect TCP SYN packets that carry payload data — a classic IDS evasion / OS fingerprinting trick.

## Decisions
- **Variant**: SYN packets with non-zero payload (tcp.len > 0 on a pure SYN, i.e., flags == 0x02)
- **Protocol/Port**: TCP, any port (generic detection)
- **Rule intent**: EVASION (SYN-with-payload is an evasion/fingerprinting technique, not a direct attack)
- **Thresholds**: None — single-packet signature. Any SYN with payload is suspicious.
- **PR**: no (unattended run, no origin remote)
- **Issue**: no (unattended run)

## Unanswered (ASSUMED)
- ASSUMED: EVASION type (SYN-with-payload is a known evasion/fingerprinting technique)
- ASSUMED: Single-packet detection (no rate/count threshold needed)
- ASSUMED: No benign traffic false-positive concern (normal TCP SYN has zero payload)

## Evidence
- Evidence pcap: check/pcap/13.data_in_SYN.pcap (SYN with 19 bytes of 'A' payload)
- Benign pcap: to be determined (need a normal SYN pcap)
