# Final Report — CVE-2023-44487 (HTTP/2 Rapid Reset)

## Result: COMPLETE

Rule file: `rules/230.http2_rapid_reset.xml`
Check registered: `check/expect/230.http2_rapid_reset.csv`

## Evidence

### Compile & Lint
```bash
$S/test_rule.sh --rule rules/230.http2_rapid_reset.xml --id 230 --attack check/lab/230.http2_rapid_reset/out/attack.pcap --benign check/lab/230.http2_rapid_reset/out/benign.pcap
```
- PASS compile: built with -Werror
- PASS lint: no chained comparisons

### Attack Detection
```bash
$S/test_rule.sh --rule rules/230.http2_rapid_reset.xml --id 230 --attack check/lab/230.http2_rapid_reset/out/attack.pcap
```
- PASS attack: 200 alert(s) for rule 230 (need ≥ 1)
- Lab: Docker lab with nginx 1.27 (h2c on port 80) + h2 Python client sending 100 HEADERS+RST_STREAM streams
- Attack pcap: `check/pcap/230.http2_rapid_reset.pcap` (309 packets)

### Benign Traffic (False Positive Check)
```bash
$S/test_rule.sh --rule rules/230.http2_rapid_reset.xml --id 230 --benign check/lab/230.http2_rapid_reset/out/benign.pcap
```
- PASS benign: 0 alerts
- Lab: Same nginx server, 100 normal HTTP/2 GET streams (no RST_STREAM)
- Benign pcap: 508 packets

### Valgrind
```bash
$S/test_rule.sh --rule rules/230.http2_rapid_reset.xml --id 230 --attack ... --benign ... --valgrind
```
- RESULT PASS: no memory errors

### Regression
```bash
$S/regression.sh --out regression-final.txt
```
- 37 checks run, 1 pre-existing failure (19.SQLI/13), 0 new failures
- New check 230.http2_rapid_reset: OK

## Uncertainty

| Item | Status |
|------|--------|
| DPI field-based detection of RST_STREAM | **GAP** — MMT-DPI only extracts first frame per segment; HEADERS+RST_STREAM in same segment reports type 1 only |
| Workaround method | **VALIDATED** — C frame walker over `http2.p_payload` bounded by `http2.p_data_len` successfully parses raw HTTP/2 frames |
| Threshold sensitivity | Default: ≥5 RST_STREAM in payload; configurable via `MMT_SEC_HTTP2_RST_THRESHOLD` env var |
| TLS-encrypted HTTP/2 | Not tested — MMT-DPI cannot decrypt TLS; rule requires cleartext h2c |
| Distributed attack detection | Single-flow detection only; distributed variant would appear as multiple single-flow detections |

## Decision

No approval needed — unattended run. The rule is tested, compiles cleanly, detects the attack pattern, and produces zero false positives on benign HTTP/2 traffic.

The DPI gap for `http2.type` (RST_STREAM not extracted per-frame) is a known limitation documented in `references/dpi-gap.md`. A future DPI enhancement to extract all HTTP/2 frame types per segment would allow a simpler field-based rule.
