# Final Report: Rule 230 — TCP SYN with Payload Detection

## Result: COMPLETE

Rule file: `rules/230.syn_with_payload.xml`

## Evidence

### Attack Detection
```bash
skills/mmt-rule-generator/scripts/test_rule.sh --rule rules/230.syn_with_payload.xml --id 230 --attack check/pcap/13.data_in_SYN.pcap --benign check/pcap/10.http.port.pcap
```
**Result:** PASS — 1 alert on attack pcap (SYN with 20 bytes payload), 0 alerts on benign pcap

### Valgrind (memory safety)
```bash
skills/mmt-rule-generator/scripts/test_rule.sh --rule rules/230.syn_with_payload.xml --id 230 --attack check/pcap/13.data_in_SYN.pcap --benign check/pcap/10.http.port.pcap --valgrind
```
**Result:** PASS — no memory errors

### Regression (36 checks)
```bash
skills/mmt-rule-generator/scripts/regression.sh --out regression-final.txt
```
**Result:** 0 failing of 36 — all checks pass

### Cross-detection (true positives on other pcaps)
The rule also correctly detects SYN-with-payload in:
- `check/pcap/14.illegal_port.pcap` — 1 alert (SYN with 20 bytes)
- `check/pcap/17.smtp.pcap` — 1 alert (SYN with 25 bytes)
- `check/pcap/19.SQLI.pcap` — 1 alert (SYN with 26 bytes)

All registered in `check/expect/*.csv`.

## Uncertainty
- No lab-generated traffic was created; detection verified against repo pcaps only
- Rule detects any TCP SYN with `tcp.payload_len > 0` — this is intentionally broad since any SYN with payload is anomalous per RFC 793
- `tcp.payload_len` attribute is supported and extracted by MMT-DPI v1.10.1

## Decision
No approval needed (unattended run, no PR to open). The rule is complete, tested, and integrated.

## Files Changed
- `rules/230.syn_with_payload.xml` — new rule
- `check/expect/13.data_in_SYN.csv` — added 1 line for rule 230
- `check/expect/14.illegal_port.csv` — added 1 line for rule 230
- `check/expect/17.smtp.csv` — added 1 line for rule 230
- `check/expect/19.SQLI.csv` — added 1 line for rule 230
