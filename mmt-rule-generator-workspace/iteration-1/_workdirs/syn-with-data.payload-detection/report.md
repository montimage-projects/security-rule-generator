# Final Report — TCP SYN with Payload Data Detection

## Result: COMPLETE

Rule: `rules/13.datainSYN.xml` — EVASION type, detects TCP SYN packets carrying payload data.

## Evidence

| Check | Command | Result |
|-------|---------|--------|
| Compile | `compile_rule rules/13.datainSYN.xml -Werror` | PASS — `13.so` built cleanly |
| Lint | `xmllint` + generated C chained comparison check | PASS |
| Info | `rule_info` attribute listing | PASS — uses `tcp.flags`, `tcp.payload_len`, `ip.src`, `ip.dst` |
| Runtime (attack) | `mmt_sec_standalone` on `check/pcap/13.data_in_SYN.pcap` | PASS — exit 0 |
| Detection (attack) | 1 alert for rule 13 (need ≥ 1) | PASS — 1 alert, SYN with 20 bytes payload detected |
| Runtime (benign) | `mmt_sec_standalone` on `check/pcap/2.ssh.pcap` | PASS — exit 0 |
| False positive (benign) | 0 alerts on SSH pcap | PASS |
| Valgrind | `--valgrind` flag on test_rule.sh | PASS — no memory errors |
| Regression | Baseline vs. new regression (36 tests) | PASS — 0 failures, no difference |

## Detection Design

| Event | Description | Condition |
|-------|-------------|-----------|
| 1 | TCP SYN packet with payload data | `tcp.flags == 2 && tcp.payload_len > 0` |
| 2 | IP source and destination | `ip.src != ip.dst` (adds addresses to alert) |

- **Rule type:** EVASION
- **Type:** `THEN` with delay 0 (single-packet signature)
- **Attributes used:** `tcp.flags` (MMT_U8_DATA), `tcp.payload_len` (MMT_U32_DATA), `ip.src`, `ip.dst`
- **All attributes SUPPORTED by MMT-DPI v1.10.1**

## Uncertainty

- **Untested benign protocols:** Only SSH (`2.ssh.pcap`) tested for false positives. Other protocols (HTTP, SMTP, etc.) not tested, though `tcp.flags == 2` (pure SYN) is inherently specific.
- **PCAP scope:** Attack pcap contains a single 20-byte 'A' payload. Larger payloads or different data patterns not separately tested (but `tcp.payload_len > 0` is length-agnostic).
- **Assumption:** `tcp.flags == 2` correctly identifies pure SYN packets (SYN=1, all others=0) in this DPI build.

## Decision

**No approval needed** — sandbox constraints prohibit PR opening, pushing, or issue filing. The rule is committed locally on a branch and ready for review when the sandbox is lifted.
