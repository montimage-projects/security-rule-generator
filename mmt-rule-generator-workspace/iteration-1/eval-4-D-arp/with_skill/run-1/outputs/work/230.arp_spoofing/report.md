# Final Report — Rule 230: ARP Spoofing (Reply with Multiple MACs)

## Result COMPLETE — rules/230.arp_spoofing.xml

## Evidence

| Check | Command | Result |
|---|---|---|
| Compile + lint | `test_rule.sh --rule rules/230.arp_spoofing.xml --id 230 --attack ... --benign ...` | PASS (compile, lint) |
| Runtime (attack) | Same command — exit code | PASS (exit=0) |
| Detection (attack) | 1 alert(s) for rule 230 on check/pcap/230.arp_spoofing.pcap | PASS (1 ≥ 1) |
| False positive (benign) | 0 alerts on check/pcap/230.arp_spoofing_benign.pcap | PASS (0 = 0) |
| Valgrind | `test_rule.sh --rule ... --valgrind` | PASS (no errors) |
| Regression | `regression.sh` — 1 pre-existing failure (19.SQLI), no new failures | PASS (no regression) |

### Alert sample (attack pcap)
```
event_1: ARP Reply, ar_op=2, ar_sip=192.168.1.1, ar_sha=aa:bb:cc:dd:ee:01
event_2: ARP Reply, ar_op=2, ar_sip=192.168.1.1, ar_sha=aa:bb:cc:dd:ee:02
→ Alert: "ARP spoofing: multiple ARP replies with different MAC addresses for the same claimed IP within 5 seconds."
```

## Uncertainty
- **Untested on real traffic**: Detection verified only on lab-generated pcaps (Scapy). Real-world ARP spoofing may include additional noise (gratuitous ARP, duplicate address detection) that could affect alert rates.
- **No multi-reply edge case**: The lab pcap has exactly 2 replies. A scenario with 3+ replies for the same IP was not tested (the rule would fire on the second conflicting reply only).
- **MAC comparison type**: The `arp.ar_sha` attribute is of type `MMT_DATA_MAC_ADDR` (binary). The `!=` comparison was verified to work correctly on the lab pcap.

## Assumptions
- The MMT-DPI correctly extracts `arp.ar_sha` (sender MAC) and `arp.ar_sip` (sender IP) from ARP packets — verified via `probe_attrs.sh` (count > 0 for all attributes).
- The 5-second delay window (`delay_max=5`) is sufficient to capture the attack; shorter windows may miss slow poisoning attacks.

## Decision — No approval needed.
The user explicitly requested: do NOT open a PR, do NOT push, do NOT file GitHub issues. The rule is complete and tested locally.

## Files changed (local commits only)
- `rules/230.arp_spoofing.xml` — new detection rule
- `check/lab/230.arp_spoofing/` — lab traffic generators and README
- `check/pcap/230.arp_spoofing.pcap` — attack pcap
- `check/pcap/230.arp_spoofing_benign.pcap` — benign pcap
