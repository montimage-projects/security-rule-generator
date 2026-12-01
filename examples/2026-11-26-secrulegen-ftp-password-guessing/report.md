# Rule 230 — FTP password guessing (T1110.001): COMPLETE

Rule: `rules/230.ftp_password_guessing.xml`

Detects 5 failed FTP logins (server reply `530`) from one FTP server to the same client within 60 s; 4 alerts on the lab attack trace (8 x 530), 5 on the session-style trace (9 x 530), 0 on both benign lab traces.

## How the attack works and how the rule detects it
An attacker tries many passwords on the cleartext FTP control channel (TCP/21). Each wrong `PASS` draws `530 Not logged in.` (RFC 959) from the server. The rule is an ATTACK-type `THEN` chain of 5 events on `ftp.packet_response_code == 530`. Events 2–5 are tied to event 1 by `ip.src == ip.src.1` and `ip.dst == ip.dst.1` (same server, same client; TCP ports are not keyed, so one-connection-per-guess and several-guesses-per-connection are both caught). The `THEN` chain is left-nested and each step must follow within 60 s of the previous. An `em_ftp_within_window(meta.utime, meta.utime.1)` check then bounds the whole burst: each of events 2–5 must be at most 60 s after event 1. The client (`ip.dst` of the reply) is the attacker. Overlapping windows give N−4 alerts for N failures.

## How the attack works and how the rule detects it (added on 2026-11-27, after the run)

_Added for [#62](https://github.com/montimage-projects/security-rule-generator/issues/62), after the run: written from the rule files and this report, with sources limited to those already recorded in the repository. Each rule file gained a matching `Attack:` / `Signal:` / `Sources:` header comment; no rule logic changed._

### Rule 230 — FTP password guessing (T1110.001)

**Attack.** The attacker connects to an FTP server on TCP/21 and sends USER and PASS commands with one password after another from a list, either several guesses per control connection or a new connection per guess. Every wrong password draws the reply `530 Not logged in.` (RFC 959); a right guess gets `230` and gives the attacker an FTP account.

**Signal.** FTP control channel, server to client: reply code 530 (`ftp.packet_response_code`), 5 times from the same server IP to the same client IP within 60 s of the first. TCP ports are not part of the key, so per-connection and per-session guessing both count, and the client (destination of the replies) is the attacker. It is distinctive because a user who mistypes a password gets one or two 530 replies and then logs in, not five in a minute.

**Rule logic.** An ATTACK property of 5 `COMPUTE` events chained by left-nested `THEN` operators, each step within 60 s of the previous one. Event 1 matches any 530 reply (`ip.src != ip.dst`) and records `meta.utime`; events 2 to 5 need another 530 with `ip.src == ip.src.1` and `ip.dst == ip.dst.1`, and the embedded `em_ftp_within_window(meta.utime, meta.utime.1)` checks that each is at most 60 s (`FTP_GUESS_WINDOW_SEC`) after event 1, so the whole burst fits in 60 s. Overlapping windows give N−4 alerts for N failures; the rule and the report agree.

**Look-alikes.** A NAT gateway or shared host whose users fail logins at the same server, or a monitoring probe that logs in with a wrong password, can reach 5 x 530 in 60 s and alerts; the rule cannot tell it from an attacker. A single mistyped password followed by a successful login, and a normal login, stay below the threshold (tested, 0 alerts). 530 replies to commands sent before login also count (not tested).

**Evasions.** Slow guessing, with more than 60 s between the first and the fifth failure, is missed (tested on retimed copies: 15 s between replies gives 0 alerts). Password spraying across many servers (T1110.003), spreading the guesses over many source IPs (not tested) and FTPS with a TLS-wrapped control channel are not seen. Servers with multi-line or other failure replies were not tested; only ProFTPD's single-line 530 was seen.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1110/001/ — ATT&CK password guessing sub-technique; lists FTP (21/TCP) among the commonly targeted services.
- Attack: https://www.rfc-editor.org/rfc/rfc959.txt — RFC 959: a failed PASS is answered with 530 "Not logged in".
- Detection: https://www.snort.org/rule_docs/1-13360 — Talos rule doc for the FTP 530 login-failed response: many 530 failures from one IP can indicate FTP password brute-forcing.
- Detection: https://rules.emergingthreats.net/open/suricata/rules/emerging-scan.rules — ET Open sid 2002383 flags repeated FTP 530 login-failure responses to one client, the same pattern.

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing
- CVE: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json


## Checks
| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| DPI declared | `dpi_lookup.py check ftp.packet_response_code ftp.packet_type ip.src ip.dst ftp.last_response_code` | 5/5 found (also `meta.utime` OK) | PASS |
| DPI extracted | `probe_attrs.sh check/lab/230.ftp_bruteforce/out/attack.pcap ftp.packet_response_code ...` | 24 response packets (8x220, 8x331, 8x530; tshark: 8 x 530); session 21; benign 8; typo 10 | PASS |
| Compile (-Werror) + lint | `test_rule.sh --rule rules/230.ftp_password_guessing.xml --id 230 ...` | 230.so built, lint PASS | PASS |
| Runtime | same, with `--valgrind` | exit 0 on all 4 traces, no valgrind error | PASS |
| Detection | `test_rule.sh` on lab `attack.pcap`, `attack-session.pcap` | 4 and 5 alerts | PASS |
| Threshold boundary | `editcap -r attack.pcap first4/first5` (`compare/boundary/`) | first 4 x 530 → 0 alerts; first 5 → 1 alert | PASS |
| Window boundary | `compare/boundary/stretch.py attack.pcap <gap>`: lab trace retimed so 530 replies are gap s apart (derived, not a lab capture) | gap 14 s (span ≈ 57 s) → 4 alerts; gap 15 s (span ≈ 61 s) → 0; gap 30/59/61 s → 0 | PASS |
| False positives | lab `benign.pcap` (1 login, 0 x 530), lab `benign-typo.pcap` (1 x 530 then 230) — same FTP server | 0 alerts, 0 alerts | PASS |
| Regression | `regression.sh` vs baseline | baseline 0 failing of 36; after 0 failing of 38; rule 230 fires on no stock pcap | PASS |
| `check/` registration | `add_check.sh --id 230 --pcap ...` → `make _check.<name>` | `=> OK` for `230.ftp_password_guessing` and `..._session`; the benign pcaps give no alert so cannot be registered | PASS |
| Existing-rule search | Step 2 search + post-generation re-check | 0 rules cover the same indicator; rule 48 compared, 1, 220, 95, 96 related-not-compared | — |
| External traces | repo `check/pcap`, `test/pcap`; Wireshark SampleCaptures; NETRESEC | none found | — (none found) |

## Results per trace
| Trace | Kind | Provenance | Role | Expected | New rule 230 | Existing rule 48 |
|---|---|---|---|---|---|---|
| `check/pcap/230.ftp_password_guessing.pcap` (= lab `out/attack.pcap`) | generated | lab capture, 110 frames, sha256 2a216df411c4, ProFTPD, 8 x 530, one connection per guess | attack (V2 per-connection) | ≥1 | 4 | 0 |
| `check/pcap/230.ftp_password_guessing_session.pcap` (= lab `out/attack-session.pcap`) | generated | lab capture, 65 frames, sha256 cf52fc14d0bf, 9 x 530, 3 per connection | attack (V1 per-session) | ≥1 | 5 | 0 |
| `check/lab/230.ftp_bruteforce/out/benign.pcap` | generated | lab capture, 24 frames, sha256 b5ff631e8975 | benign (1 login, 230) | 0 | 0 | 0 |
| `check/lab/230.ftp_bruteforce/out/benign-typo.pcap` | generated | lab capture, 27 frames, sha256 c196c21d654c | benign (1 x 530 then 230) | 0 | 0 | 0 |
| `compare/boundary/attack_first4_530.pcap`, `attack_first5_530.pcap`, `attack_gap{10,14,15,16,20,22,25,28,30,59,61}s.pcap` | generated, derived (truncated/retimed from the lab attack trace) | derived from sha256 2a216df411c4 | threshold/window boundary | see Checks | see Checks | — |

External traces: None found — searched: `check/pcap`, `test/pcap` (tshark `tcp.port==21`), Wireshark SampleCaptures (only benign FTPv6 captures), NETRESEC PcapFiles (only benign LBNL FTP) for "ftp".

## Comparison with existing rules
- `rules/48.FTP_bounce_scan.xml` (found Step 2 by keyword `ftp`): checks `ftp.packet_request` = PORT with 4 different parameters in a row. Different attack; 0 alerts on all four lab traces (`compare/existing-48.txt`), so the new rule adds FTP login-failure coverage: `new rule adds coverage`.
- Related, not compared: `rules/1.ssh.xml` (SYN-count SSH brute force, port 22: same technique, other protocol, other indicator), `rules/220`, `95`, `96` (use `meta.utime` for rate/window only).
- No rule uses `ftp.packet_response_code`, and no rule checks 530 (`grep` of `rules/*.xml`).
- Snort/Suricata/ET rules were not consulted (none supplied).

## Artifacts
- Rule: `rules/230.ftp_password_guessing.xml`
- Test: `check/pcap/230.ftp_password_guessing.pcap`, `check/pcap/230.ftp_password_guessing_session.pcap`, `check/expect/230.ftp_password_guessing.csv`, `check/expect/230.ftp_password_guessing_session.csv`
- Comparison runs: `compare/` in the bundle (`new.txt`, `existing-48.txt`, `boundary/`)
- Lab: `check/lab/230.ftp_bruteforce/` (mission.md, expect.json, mechanism.md, attack.py with modes attack/attack-session/benign/benign-typo, victim-image, out/*.provenance.json, out/verify.json, out/*.md)
- DPI request: none needed (SUPPORTED)
- PR: not opened: unattended run, `PR: no`

## Sources
- https://attack.mitre.org/techniques/T1110/001/ (`fetch_intel.py T1110.001`)
- RFC 959 §4.1.3 / §5.4 (reply codes, 530): https://www.rfc-editor.org/rfc/rfc959.txt
- Pcaps: all four traces are `lab capture` from cyberlab (local checkout, no lease), lab `check/lab/230.ftp_bruteforce/`, victim ProFTPD built from pinned Debian (image `cyberlab-230-ftp-bruteforce-victim`, a local build; digests in each `out/*.provenance.json`), client python:3.12-slim `ftplib`, tools image cyberlab/tools:local. The boundary pcaps are derived from the lab attack trace (truncated / retimed with editcap and scapy), not lab captures.

## Limits and assumptions
- The threshold 5 x 530 / 60 s is ASSUMED (no site policy); it is a constant `FTP_GUESS_WINDOW_SEC` and a 5-event chain in the XML, not an environment variable.
- A shared NAT gateway or a monitoring probe with ≥5 failed logins in 60 s will alert. Slow guessing (more than 60 s from the first to the fifth failure) is not detected, nor password spraying over several servers (T1110.003).
- FTPS/TLS-wrapped control channels are invisible; pipelined/multi-line replies were not tested. Only the ProFTPD reply format (530 single-line) was seen; other servers use the same code per RFC 959 but were not tested.
- N failures give N−4 alerts (overlapping windows), not one alert per attack.
- Window behaviour of nested `THEN` was measured, not documented: in the first draft (2+3 nesting, `delay_max=60` everywhere) the 5-reply burst could span up to ~120 s, which contradicted the description, so the final rule adds the explicit `meta.utime` bound. The 60 s boundary is tested only on retimed copies of the lab trace, to within about 1 s (the 5th reply came ≈1.3 s after the 1st in the original).
- Rule 56 (SYN flood heuristic) also alerts on the lab attack pcap; it is registered in the expect file as stock-rule output and is unrelated to this rule.
- The lab's victim image is built locally and kept (`cyberlab-230-ftp-bruteforce-victim:latest`); `cyberlab down check/lab/230.ftp_bruteforce --images` removes it.
- Step 6 iterations: 2 design iterations counted, n/5.

## Decision
No approval needed. (Review point: confirm the 5 / 60 s threshold fits the deployment. No PR was opened and no issue was filed.)
