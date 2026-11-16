# Lab: Rule 230 — ARP Spoofing Detection

## What it simulates
ARP spoofing (reply spoofing / ARP cache poisoning): an attacker sends multiple ARP Reply packets for the same target IP, each with a different sender MAC address. This causes the victim to update its ARP cache with incorrect MAC-to-IP mappings.

## How to regenerate

```bash
cd check/lab/230.arp_spoofing
/tmp/scapy-venv/bin/python3 attack.py   # generates attack.pcap
/tmp/scapy-venv/bin/python3 benign.py   # generates benign.pcap
```

## Expected alert count
- **attack.pcap**: 1 alert (two replies with different MACs for same claimed IP)
- **benign.pcap**: 0 alerts (single reply, no conflict)

## Files
- `attack.py` — Scapy script generating attack traffic
- `benign.py` — Scapy script generating normal ARP traffic
- `attack.pcap` — 3 packets: 1 ARP Request + 2 ARP Replies (different MACs)
- `benign.pcap` — 2 packets: 1 ARP Request + 1 ARP Reply
