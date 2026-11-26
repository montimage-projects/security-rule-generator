# Step reports

The step reports the agent printed during the run, verbatim (call numbers refer to [trace.md](trace.md)). Steps 1, 2, 8 and 9 printed no separate block: intake and research are in [../brief.md](../brief.md) and [../research.md](../research.md), and the report is [../report.md](../report.md).

## Call 10

```text
◆ Step 0 — Preflight
··································································
  Repo synced:        √ git fetch + pull --rebase: already up to date (main)
  Binaries:           √ compile_rule, mmt_sec_standalone, rule_info present (Linux host, no container needed)
  DPI header:         √ MMT-DPI 1.11.0 (d9775bf) from libmmt_core.so
  Baseline regression:√ 0 failing of 36 ($WORK/regression-baseline.txt)
  cyberlab:           √ local checkout .../cyberlab/skills/cyberlab/scripts (no lease)
  Result:             PASS
```

## Call 27

```text
◆ Step 3 — Explain and design
··································································
  Explanation given:  √ 530 replies from server to one client = failed FTP logins; 5 within 60 s
  Design approved:    √ approved via ask_user (recorded recommended answer)
  Result:             PASS
```

## Call 38

```text
◆ Step 4 — Check MMT-DPI feasibility
··································································
  Declared:   √ dpi_lookup.py check: ftp.packet_response_code, ftp.packet_type, ip.src, ip.dst all OK (5/5)
  Extracted:  √ probe_attrs.sh on lab attack.pcap: ftp.packet_response_code 24 packets (8x220,8x331,8x530 as tshark shows); attack-session 21; benign 8; benign-typo 10
  Verdict:    SUPPORTED (no DPI request needed)
  Result:     PASS
```

## Call 43

```text
◆ Step 5 — Write the rule
··································································
  Rule id free:                 √ 230 from next_rule_id.sh
  XML written:                  √ rules/230.ftp_password_guessing.xml (xmllint OK)
  Descriptions match conditions:√ each event: 530 reply; events 2-5 tie server+client to event 1
  Result:                       PASS
```

## Call 61

```text
◆ Step 6 — Test and improve
··································································
  Lab traces (cyberlab RESULT):  √ attack, attack-session, benign, benign-typo each RESULT PASS (lab capture, ProFTPD)
  Compile+lint:                  √ 230.so built with -Werror; lint PASS
  Runtime:                       √ exit=0 on all 4 traces (valgrind run, no error)
  Detection:                     √ 4 alerts on attack.pcap (8x530), 5 on attack-session.pcap (9x530); boundary: 4x530 -> 0, 5x530 -> 1; retimed 14s gaps (span 56 s) -> 4, 15s gaps (span >60 s) -> 0
  False positives:               √ 0 on benign, 0 on benign-typo
  Iterations n/5:                √ 2/5 counted design changes (nested THEN window semantics -> em_ timestamp bound); main run PASS first time per version
  Existing-rule re-check:        √ no other rule on ftp 530/ftp.packet_response_code (rules 220/95/96 share only meta.utime)
  Comparison runs:               √ new rule vs rule 48 on same traces (48: 0 alerts on attack; different attack); external traces: none found
  Result:                        PASS
```

## Call 66

```text
◆ Step 7 — Integrate into check/
··································································
  check/ registered:        √ check/expect/230.ftp_password_guessing.csv (5 lines: 4 rule 230 + 1 rule 56), ..._session.csv (5 lines); make _check => OK; benign pcaps give no alert so are not registrable (kept in lab out/)
  New failures classified:  √ regression 0 failing of 38 (baseline 0 of 36); git status lists only this run's rules/, check/ files. Rule 56 (SYN flood heuristic) also fires on lab attack.pcap: stock-rule alert, registered as-is
  Result:                   PASS
```
