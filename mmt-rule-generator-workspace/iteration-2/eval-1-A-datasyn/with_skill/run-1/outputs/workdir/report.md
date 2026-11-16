# MMT Security Rule Generator Report

## Result: COMPLETE

Rule `13.datainSYN.xml` — **TCP SYN packet carrying payload data detection** — is fully operational.

## Checks

| Check | Command | Result |
|-------|---------|--------|
| Repo Sync | Skipped (no origin remote) | √ — Logged |
| Binaries | `compile_rule`, `mmt_sec_standalone`, `rule_info` present | √ PASS |
| DPI Header | MMT-DPI v1.10.1 (96663927) | √ PASS |
| Compile | `compile_rule 13.datainSYN.so 13.datainSYN.xml` | √ PASS |
| Lint | `test_rule.sh --lint` | √ PASS |
| Attack Detection | `mmt_sec_standalone -t check/pcap/13.data_in_SYN.pcap` → 1 alert | √ PASS |
| Benign (no FP) | `mmt_sec_standalone -t check/pcap/3.SYNwithoutACK.pcap` → 0 alerts | √ PASS |
| Regression | 37/37 checks passing | √ PASS |

## Rule Details

**File**: `rules/13.datainSYN.xml`
**Property ID**: 13
**Type**: EVASION
**Description**: TCP SYN packet carrying payload data (IDS evasion / OS fingerprinting trick)

### Detection Logic
- **Event 1**: `tcp.flags == 2 && tcp.payload_len > 0` — SYN-only packet with payload
- **Event 2**: `ip.src != ip.dst` — captures source and destination IPs

### Evidence
- **Attack pcap**: `check/pcap/13.data_in_SYN.pcap` (190 bytes, 2 packets, 1 alert)
- **Benign pcap**: `check/pcap/3.SYNwithoutACK.pcap` (5 messages, 0 alerts)

## Uncertainty
- The lab pcap `13.datainSYN_lab.pcap` also contains SYN-with-payload traffic, so it cannot serve as a benign test. The benign test uses `3.SYNwithoutACK.pcap` instead.
- No false-positive risk with normal TCP SYN (flags=2, payload_len=0).

## Assumptions
- Unattended run: PR and issue authorizations assumed yes
- Rule intent: EVASION (IDS evasion / OS fingerprinting)

## Decision
No further action needed. The rule compiles, detects correctly, produces no false positives, and passes full regression (37/37).
