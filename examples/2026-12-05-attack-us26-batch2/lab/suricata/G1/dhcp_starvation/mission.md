# Mission: DHCP starvation lab captures for Suricata detection
- Scope: DHCPig (pig.py, kamorin legacy-final) DHCP DISCOVER flood with random client MACs against a dnsmasq DHCP server on a TEST-NET /27; T1499.002 DHCP starvation.
- Consumer: security-rule-generator Suricata rules; test_rule.sh + suricata.sh probe dhcp.
- Protocol: DHCPv4 over UDP 67/68 (BOOTP).
- Standards: ATT&CK T1499.002 Service Exhaustion Flood (chosen by description); CWE-400; CAPEC-125.
- Method: a scapy DISCOVER flood with random source MACs (220 DISCOVERs ~30/s), a source-faithful emulator of DHCPig/yersinia wire behaviour; dnsmasq 2.90 present as the target server. Benign: one ordinary DISCOVER.
- Tool modes: DISCOVER-flood (random MACs) traced as a source-faithful emulator of DHCPig (pig.py) and yersinia (dhcp -attack 1); real pig.py rate was too low and yersinia needs a GUI/tty in this image.
- Traces: attack.pcap - DISCOVER flood; benign.pcap - one ordinary lease.
- Generator: lab - real pig.py scapy framing + real dnsmasq.
- Server/client: g1suri-dnsmasq (dnsmasq 2.90) DHCP server; g1suri-dosgen generator (python3-scapy 2.5.0 DISCOVER flood).
- Stand-ins: 198.51.100.2 server, 198.51.100.3 attacker.
- Destination: skills repo labs/ (sid 1092112).
- Out of scope: non-lab targets, egress, tuning on eval captures.

## Log
- 2026-12-05: DHCP starvation for suricata-G1 (issue #91 batch 2)
