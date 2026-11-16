# Final Report — MMT Rule Generator

## Result: COMPLETE

**Rule**: `rules/230.ssh_bruteforce.xml` (property_id=230)
**ATT&CK**: T1110.001 — Password Guessing (SSH brute force)

## Evidence

| Check | Command | Result |
|---|---|---|
| Compile | `compile_rule -Werror` | PASS — `230.so` built with zero warnings |
| Lint | Generated C check | PASS — no chained comparisons |
| Info | `rule_info` | PASS — 4 variables: ip.dst, ip.src, tcp.dest_port, tcp.flags |
| Runtime (attack) | `mmt_sec_standalone` on `1.ssh_brute.pcap` | PASS — exit=0 |
| Detection (attack) | `test_rule.sh --attack` | PASS — 3 alerts for rule 230 |
| Runtime (benign) | `mmt_sec_standalone` on `2.ssh.pcap` | PASS — exit=0 |
| False positive (benign) | `test_rule.sh --benign` | PASS — 0 alerts |
| Valgrind | `test_rule.sh --valgrind` | PASS — no errors |
| Regression | `regression.sh` (after) vs baseline | PASS — only pre-existing `19.SQLI` failure |
| Integration | `add_check.sh` + `make _check.230.ssh_bruteforce` | PASS — OK |

## Detection Logic

The rule detects 4+ TCP SYN packets to port 22 from the same source IP to the same destination IP within a 10-second window. Each event back-references event 1's `ip.src` and `ip.dst` to ensure the same flow.

- Event 1: TCP SYN to port 22 (context)
- Event 2: TCP SYN to port 22 from same src/dst (2nd connection)
- Event 3: TCP SYN to port 22 from same src/dst (3rd connection)
- Event 4: TCP SYN to port 22 from same src/dst (4th connection)

## Uncertainty

- **Threshold**: 4 connections in 10 seconds is a heuristic. The attack pcap has 6 connections in ~9 seconds. The threshold may need tuning for environments with heavy SSH automation.
- **DPI attributes**: Detection relies on `tcp.flags`, `tcp.dest_port`, `ip.src`, `ip.dst` — all confirmed SUPPORTED by MMT-DPI v1.10.1.
- **Benign coverage**: Only tested against `2.ssh.pcap` (single SSH session). Other benign SSH patterns (e.g., multi-session admin) not tested.
- **Assumed threshold**: 4+ connections in 10 seconds (unattended assumption).

## Decision

**No approval needed.** The rule compiles, detects the attack, stays silent on benign traffic, and introduces no regression. The rule file is ready for integration.

## Next Steps

1. Commit `rules/230.ssh_bruteforce.xml` to the mmt-security repository
2. Commit updated `check/expect/230.ssh_bruteforce.csv` (3 alert lines)
3. Verify with production traffic before deployment

## Step 9 — Pull Request: SKIPPED

No `origin` remote is configured on this repository. A PR cannot be filed without a pushable remote. The rule file and expect file are ready for manual commit.
