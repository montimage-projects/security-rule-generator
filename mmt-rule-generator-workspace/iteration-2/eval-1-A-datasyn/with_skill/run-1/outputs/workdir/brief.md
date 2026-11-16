# Attack Brief: TCP SYN Packets with Payload Data

## Attack Description
Detect TCP SYN packets that carry payload data — a classic IDS evasion / OS fingerprinting trick.

## Classification
- Type: Plain text description
- Protocol: TCP
- Rule Intent: EVASION (IDS evasion technique)

## Assumptions (unattended run)
- Variant: SYN packets with non-zero payload (not pure SYN)
- Target: TCP, any port
- Rule type: EVASION
- Thresholds: Let the skill propose (SYN + payload_len > 0)
- Authorizations: PR = ASSUMED: yes (unattended), Issue = ASSUMED: yes (unattended)

## Evidence
- Evidence pcap: check/pcap/13.data_in_SYN.pcap (already exists in repo)
- Benign pcap: check/pcap/13.datainSYN_lab.pcap (for comparison)

## Notes
- Rule already exists as `13.datainSYN.xml` in the repository
- The rule was failing regression because expect file was empty
