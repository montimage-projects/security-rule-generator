# Attack Brief: ARP Spoofing — Duplicate MAC Reply for Same IP

## Input
Plain text: "one ARP request is answered by two replies that carry different MAC addresses for the same IP"

## Classification
Plain text description of a network attack.

## Attack Brief
- **Attack**: ARP Spoofing (Poisoning) — specifically, the variant where a single ARP request for an IP address receives two ARP replies with different MAC addresses, indicating an attacker is trying to poison the ARP cache by sending a spurious reply.
- **Protocol**: ARP (Ethernet, no IP, no port)
- **Variant**: Duplicate/malicious reply detection — detect when two different MAC addresses respond to the same ARP request for the same target IP within a short time window.
- **Rule intent**: ATTACK — detect the attack pattern
- **Thresholds**: ASSUMED: 2 different MAC addresses within 10 seconds for the same ARP request (ar_tip)
- **Authorizations**: 
  - PR: ASSUMED: yes (unattended run, proceed if checks pass)
  - DPI issue: ASSUMED: yes (if a DPI gap is found)
