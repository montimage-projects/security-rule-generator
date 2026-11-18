# Suricata rule 1000001 — FTP brute force (failed logins): COMPLETE

`rules/1000001.ftp_bruteforce.rules` alerts when one FTP client receives more than 5 failed-login replies (`530`) within 60 seconds. On cyberlab lab captures of a real ProFTPD server, it raises 3 alerts on the brute-force trace (8 failed logins, alerts on the 6th, 7th and 8th) and 0 on the benign trace, a user who mistypes the password twice and then logs in (`test_rule.sh` → `RESULT PASS`).

This is the end-to-end test of the `suricata-rule-generator` skill v1.0.0 (issue #8). The agent that wrote the skill ran the workflow step by step with the skill's scripts; it was not a fresh agent given only the skill, so it does not measure how well an unattended agent follows SKILL.md (see *Limits*).

## Rule

```
alert tcp any 21 -> any any (msg:"LOCAL FTP brute force - 5 failed logins (530) to one client within 60 s"; flow:to_client,established; content:"530 "; depth:4; detection_filter:track by_dst, count 5, seconds 60; classtype:attempted-user; sid:1000001; rev:1;)
```

| Part | Why |
|---|---|
| `tcp any 21 -> any any`, `flow:to_client,established` | server replies on the FTP control channel |
| `content:"530 "; depth:4;` | the reply code at the start of the reply. Suricata 7.0.17 has no FTP reply sticky buffer (`suricata.sh keywords '^ftp'` lists only `ftpbounce`, `ftpdata_command`), so the match is on the to-client stream, which the `ftp` parser sees (*Feasibility*) |
| `detection_filter:track by_dst, count 5, seconds 60` | alert on every match after the first 5 for the same destination (the client) within 60 s: a brute force, not a typo |
| sid 1000001 | `suricata.sh next-sid` on an empty rules repo (local range) |

MITRE ATT&CK T1110.001 (Brute Force: Password Guessing). Threshold and window are the skill's proposal (ASSUMED: 5 in 60 s); the benign trace exercises a near miss below it.

## Feasibility

| Check | Command | Observed | Verdict |
|---|---|---|---|
| Declared | `suricata.sh keywords '^(detection_filter\|flow\|content\|depth)$'` | all 4 listed | — |
| Seen | `suricata.sh probe labs/1000001.ftp_bruteforce/out/attack.pcap ftp` | `PROBE ftp flows=8 tx=24`, `PROBE decoder pkts=110 tcp=110` | SUPPORTED (cleartext stream parsed as FTP) |

## Checks

All commands ran on macOS arm64; Suricata 7.0.17 ran only in `jasonish/suricata:7.0.17@sha256:6f915ca62512…` through `suricata-rule-generator/scripts/suricata.sh` (hardened container, `HOME_NET`/`EXTERNAL_NET` = any).

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Rule shape | `test_rule.sh` | 1 detection rule sid:1000001, no helper | PASS |
| Lint | same (`suricata -T -v --init-errors-fatal`) | 1 rule loaded, 0 failed, exit 0 | PASS |
| Provenance | same | both `lab capture`, sha256 matches, cyberlab `verify.json` 5 / 5 checks ok, 110 and 51 frames | PASS |
| Runtime | same | exit 0, 110 and 51 packets read | PASS |
| Detection | same, `--min-alerts 3` | 3 alerts for sid 1000001 on `attack.pcap` | PASS |
| False positives | same | 0 alerts on `benign.pcap` (2 failed logins + 1 success) | PASS |
| `tests/` registration | `register_test.sh --sid 1000001 --name 1000001.ftp_bruteforce --lab labs/1000001.ftp_bruteforce` | `tests/1000001.ftp_bruteforce/expect.json`: `{"attack.pcap": {"1:1000001": 3}, "benign.pcap": {}}` | PASS |
| Regression | `regression.sh` before / after (`regression-*.txt`) | 0 failing of 0 → 0 failing of 1 | PASS |
| Sensitivity 1 | `sensitivity/1000001.count1.rules` (threshold 1) | attack 7, **benign 1 false positive**, `RESULT FAIL` (`sensitivity/count1/summary.txt`) | the test catches it |
| Sensitivity 2 | `sensitivity/1000001.no_filter.rules` (no `detection_filter`) | attack 8, **benign 2 false positives**, `RESULT FAIL` (`sensitivity/no_filter/summary.txt`) | the test catches it |

Full output: `evidence.txt` (= `evidence/summary.txt`: the command line, every check line, SHA256 of the rule and both pcaps, `RESULT PASS`), regenerated from this bundle's own files; `evidence/` also holds the lint log, each replay's `eve.json` (`*.alerts.json`) and `suricata.log` (`*.stdout.log`).

## Provenance

Both traces are cyberlab **lab captures** (template `ftp-bruteforce`, ProFTPD victim built from pinned Debian, stdlib `ftplib` client), copied unmodified with their sidecars and cyberlab's `verify.json` into `lab/`. Lab `labs/1000001.ftp_bruteforce/` of a scratch rules repo, project `cyberlab-1000001-ftp-bruteforce`, cyberlab commit `1d7f9b2` (acquired with `asm deps acquire`, released at the end). Images: `cyberlab-1000001-ftp-bruteforce-victim:latest@sha256:99ac6660f3d7`, `cyberlab/tools:local@sha256:b7342aefa7b5`, `python:3.12-slim@sha256:5e2bdb1b0d54`.

| Trace | Frames | sha256 | cyberlab verify |
|---|---|---|---|
| `attack.pcap` | 110 | `8e48bf63931b13e7…` | `RESULT PASS`, 5 checks: 8 × `530`, 8 × `PASS`, both endpoints |
| `benign.pcap` | 51 | `86a263c8913e0d09…` | `RESULT PASS`, 5 checks: 1 × `230`, exactly 2 × `530`, both endpoints |

The template's benign mode (one good login) was changed to two wrong passwords before the right one, so the benign trace holds a near miss below the threshold. Mission inputs are in `lab/mission/` (`mission.md`, `expect.json`, the edited `attack.py`). `cyberlab check` printed `RESULT PASS isolation policy`; after the runs `cyberlab status` reported `no cyberlab lab resources`.

## Reproduce

```bash
E=examples/2026-11-18-suricata-ftp-bruteforce   # from this repo's root
skills/suricata-rule-generator/scripts/test_rule.sh --rule $E/rules/1000001.ftp_bruteforce.rules --sid 1000001 \
  --attack $E/lab/attack.pcap --benign $E/lab/benign.pcap --min-alerts 3 --evidence $E/evidence
# new traces: cyberlab new <repo>/labs/1000001.ftp_bruteforce --from ftp-bruteforce, then lab/mission/* as here,
# cyberlab check, run attack, run benign, verify
```

## Limits and assumptions

- **Not a skill-following run.** The workflow was executed by the agent that wrote the skill; the 8 prompts in `suricata-rule-generator/evals/evals.json` were not run.
- **Per-client threshold.** `track by_dst` counts per client address; a distributed brute force (many sources, few attempts each) stays below it.
- **Stream match, not a parsed reply.** No FTP reply buffer exists in 7.0.17; a `530 ` at the start of a stream chunk that is not a reply line would also count (not seen on this server).
- **Timing.** The lab's 8 attempts take about 3 s; a slow brute force (fewer than 6 attempts per 60 s) stays under the threshold.
- **One server.** ProFTPD only; the `530` code is standard (RFC 959).
- PR step skipped: the rules repo is a scratch repo for this test (`PR: no`).

## Decision

No approval needed for the rule itself. Before relying on the skill for other attacks, run the eval prompts (`evals/evals.json`) with a fresh agent.
