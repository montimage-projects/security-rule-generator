# Rule 230 — phpAfterShell (CVE-2026-126714): COMPLETE

Detects the phpAfterShell exploitation precondition — an unauthenticated multipart POST carrying `PHP_SESSION_UPLOAD_PROGRESS` with a `PHPSESSID` cookie — 3 alerts on the attack trace, 0 on benign HTTP.

## How the attack works and how the rule detects it

While PHP parses an unauthenticated `multipart/form-data` request, a field named `PHP_SESSION_UPLOAD_PROGRESS` makes the RFC1867 upload-progress callback rewrite the file-backed session before app code runs. phpAfterShell kills the worker mid-write, splicing attacker-controlled bytes into the session file; the next `session_start()` deserializes injected objects → RCE (CVSS 9.2, bypasses the Oct-2026 PHP2Shell fix). The only reliable on-the-wire signal is the trigger request: the file corruption is server-side and the follow-up request looks normal. Rule 230 is a two-event THEN: event 1 matches the request head (`POST` + `multipart/form-data` Content-Type + `PHPSESSID` cookie), event 2 matches a same-flow packet (IP pair + source port back-references) whose payload holds the literal field name, within 10 s. Two events are required because real requests split headers and body across TCP segments.

## Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| DPI declared | `dpi_lookup.py check http.method http.content_type http.cookie http.uri http.p_payload http.p_data http.p_data_len` | 7/7 found | PASS |
| DPI extracted | `probe_attrs.sh check/lab/230.phpaftershell/out/attack.pcap http.method http.content_type http.cookie http.p_payload http.p_data_len` | 3/6/3/9/9 packets; samples plausible | PASS |
| Compile (-Werror) + lint | `test_rule.sh` | `230.so` built, no warning, no chained comparisons | PASS |
| Runtime | `test_rule.sh` | exit 0 on both pcaps; valgrind `--error-exitcode=99` clean | PASS |
| Detection | `check/pcap/230.phpaftershell.pcap` (lab capture) | 3 alerts for rule 230 (3 trigger POSTs: field first and after file part) | PASS |
| False positives | `check/pcap/230.phpaftershell_benign.pcap` (lab capture; GETs + multipart upload + PHPSESSID, no field) | 0 alerts | PASS |
| Regression | `regression.sh` vs baseline | 0 new failures (38/38 OK); baseline clean (0/36 failing on DPI 1.10.3) | PASS |
| `check/` registration | `add_check.sh` → `make _check.230.phpaftershell` | `=> OK`, 3 lines for rule 230 | PASS |

## Artifacts

- Rule: `rules/230.phpaftershell.xml`
- Test: `check/pcap/230.phpaftershell.pcap`, `check/pcap/230.phpaftershell_benign.pcap`, `check/expect/230.phpaftershell.csv`, `check/expect/230.phpaftershell_benign.csv`
- Lab: `check/lab/230.phpaftershell/` (mission.md, expect.json, payloads, mechanism.md, out/*.provenance.json, out/verify.json)
- DPI request: none needed — all attributes SUPPORTED
- PR: Montimage/mmt-security#49 opened on user request, then closed and the branch deleted on user request — run material is archived in `security-rule-generator/examples/2026-11-19-phpaftershell/` instead

## Sources

- intcyberdigest on X (input pointer): https://x.com/intcyberdigest/status/2123424033106514077
- Depthfirst research: https://depthfirst.com/research/phpaftershell
- CVE-2026-126714: https://www.cve.org/CVERecord?id=CVE-2026-126714
- The Hacker News: https://thehackernews.com/2026/11/phpaftershell-explained-how-hackers.html
- attack.pcap: `lab capture` — check/lab/230.phpaftershell/, victim `nginx:1.27-alpine`, generator `python:3.12-slim`, 36 frames, sha256 e8e7ff37de143760, `RESULT PASS`
- benign.pcap: `lab capture` — same lab, 32 frames, sha256 7480c1f1077b49cc, `RESULT PASS`
- DPI under test: MMT-DPI 1.10.3 (mmt-rulegen-dev:1.10.3 image); mmt-security @ Montimage/mmt-security main a78a4fd
- Lab environment: cyberlab ran from the on-disk checkout (`asm` v2.7.0 lacks `deps`); isolation was Docker-level

## Limits and assumptions

- Detects the exploitation **precondition**, shared with PHP2Shell: legitimate PHP apps using session upload progress will alert — inherent to this stage.
- HTTPS is invisible to the payload scan (documented; attacker traffic is usually TLS in production).
- ASSUMED: default `session.upload_progress.name` = `PHP_SESSION_UPLOAD_PROGRESS` and default cookie SID handling; sites renaming either evade the literal match.
- The server-side write interruption and the second-stage `session_start()` request are not network-distinguishable — out of scope by design.
- Segmentation variants: field first-in-body and after-file-part both tested (3/3 alerts); the marker split across two TCP segments is theoretically possible but unlikely at this body offset — a stream reassembly limit of the engine, noted not tested.

## Decision

No approval needed. The run bundle in `security-rule-generator/examples/2026-11-19-phpaftershell/` mirrors the mmt-security tree and can be copied into a checkout to upstream later.
