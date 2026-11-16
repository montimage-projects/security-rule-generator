# Rule 230 — ARP spoofing (duplicate MAC reply): COMPLETE

Detects ARP spoofing where two different MAC addresses reply for the same target IP within 10 seconds; 2 alerts on the attack pcap, 0 on benign ARP.

## How the attack works and how the rule detects it
ARP spoofing (ARP poisoning) is a layer-2 attack where an attacker sends forged ARP replies to associate their MAC address with a legitimate IP address. In this variant, a single target IP receives ARP replies from two different MAC addresses — one legitimate, one forged. The rule detects this by monitoring ARP replies (op=2) and alerting when two consecutive replies for the same sender IP (arp.ar_sip) have different sender MAC addresses (arp.ar_sha) within a 10-second window. This catches the spurious reply that follows a legitimate one.

## Checks
| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| DPI declared | `dpi_lookup.py check arp.ar_op arp.ar_sha arp.ar_sip` | 3/3 found | PASS |
| DPI extracted | `probe_attrs.sh attack.pcap arp.ar_op arp.ar_sha arp.ar_sip` | 4/4 packets, all extracted | PASS |
| Compile (-Werror) + lint | `test_rule.sh` | built, no warnings | PASS |
| Runtime | `test_rule.sh` | exit 0 on both pcaps | PASS |
| Detection | `check/pcap/230.arp_spoof_dup_mac.pcap` (lab, Scapy) | 2 alerts | PASS |
| False positives | `check/lab/230.arp_spoof_dup_mac/benign.pcap` (same protocol: ARP) | 0 alerts | PASS |
| Regression | `regression.sh` vs baseline | 0 new failures; 4.5.arp_spoof: 4 TP registered | PASS |
| `check/` registration | `add_check.sh` → `make _check.230.arp_spoof_dup_mac` | => OK | PASS |

## Artifacts
- Rule: `rules/230.arp_spoof_dup_mac.xml`
- Test: `check/pcap/230.arp_spoof_dup_mac.pcap`, `check/expect/230.arp_spoof_dup_mac.csv`
- Benign: `check/lab/230.arp_spoof_dup_mac/benign.pcap`
- Lab: `check/lab/230.arp_spoof_dup_mac/` (README.md, attack.py, benign.py)
- DPI request: none (all attributes supported)
- PR: not opened (unattended run, no `gh auth`)

## Sources
- MITRE ATT&CK T1557.001 — ARP Spoofing
- RFC 826 — An Ethernet Address Resolution Protocol

## Limits and assumptions
- **Threshold**: 2 different MACs within 10 seconds for the same ar_sip. This is a low threshold to catch even a single spurious reply.
- **VMware/macOS environments**: Legitimate MAC changes (VM migration, vMotion) may trigger this rule. The 10-second window and same-ar_sip requirement reduce FP risk.
- **Only catches duplicate MAC replies**: Does not detect ARP requests that poison the cache (gratuitous ARP without a preceding request).
- **Benign pcap**: Lab-generated (Scapy), not from a production capture. A production benign pcap would provide stronger false-positive confidence.
- **Valgrind**: Clean (no memory errors).

## Decision
No approval needed (unattended run). The rule compiles, detects the attack, stays clean on benign traffic, and introduces no new regression failures.
