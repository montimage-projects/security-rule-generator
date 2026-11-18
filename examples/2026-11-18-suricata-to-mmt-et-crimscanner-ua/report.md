# Rule 230 — converted from Suricata sid 2010954: COMPLETE

`rules/230.et_crimscanner_ua.xml` detects the crimscanner scanner User-Agent on HTTP GET requests. On the same cyberlab lab capture, the original ET Open rule and the converted rule both raise 3 alerts on the attack trace and 0 on the benign trace (`verify_conversion.sh` → `RESULT PASS`).

This is the end-to-end test of the `suricata-to-mmt-rule` skill v1.0.0 (issue #10). The implementing agent ran the workflow step by step with the skill's scripts. It was not a fresh agent given only the skill, so it does not measure how well an unattended agent follows the SKILL.md (see *Limits*).

## Original rule

ET Open ruleset in `ids-compare/suricata:7.0.17-etopen` (`/var/lib/suricata/rules/suricata.rules`, line 58677; `BUILD_INFO` 53581, 2026-11-18T09:18:35Z), copied verbatim (also in `rules/2010954.suricata.rules`). ET Open sids 2000000–2799999 are BSD-licensed (Copyright (c) 2003-2026, Emerging Threats); the rule and its conversion keep that licence, see `rules/NOTICE.md`:

```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET SCAN crimscanner User-Agent detected"; flow:established,to_server; http.method; content:"GET"; http.user_agent; content:"crimscanner/"; nocase; classtype:network-scan; sid:2010954; rev:6; metadata:created_at 2010_07_30, confidence High, signature_severity Informational, tag Description_Generated_By_Proofpoint_Nexus, updated_at 2020_05_04;)
```

## How the rule detects it

Suricata parses each HTTP request. It alerts when the method buffer contains `GET` and the User-Agent buffer contains `crimscanner/`, in any case. The converted rule does the same thing per packet on MMT-DPI's HTTP attributes:

- `(#strstr(http.method, 'GET') != 0)`;
- a generated `em_` helper doing a case-insensitive substring search of `crimscanner/` in `http.user_agent`;
- a second event that adds the IP pair to the alert.

The XML was produced by `suricata_parse.py --format xml --id 230 --name et_crimscanner_ua`, with no hand edits to the conditions. The only edit was two header-comment lines: evidence and variables.

## Mapping

`python3 -I suricata-to-mmt-rule/scripts/suricata_parse.py --file rules/2010954.suricata.rules` → 15 MAPPED, 3 APPROX, 0 GAP, `status_cap` COMPLETE.

| Keyword | Value | Verdict | mmt-security | Cap |
|---|---|---|---|---|
| `action` | `alert` | MAPPED | `type_property="ATTACK"` | none |
| `proto` | `http` | MAPPED | `http.*` (MMT-DPI dissector) | none |
| `src_addr` | `$EXTERNAL_NET` | APPROX | no condition (ASSUMED any) | none |
| `dst_addr` | `$HOME_NET` | APPROX | no condition (ASSUMED any) | none |
| `src_port`, `dst_port` | `any` | MAPPED | no condition | none |
| `direction` | `->` | MAPPED | attribute order | none |
| `msg` | `ET SCAN crimscanner User-Agent detected` | MAPPED | property `description` | none |
| `flow` | `established,to_server` | APPROX | implied by request-side `http.method` / `http.user_agent` | none |
| `http.method` + `content` | `"GET"` | MAPPED | `(#strstr(http.method, 'GET') != 0)` | none |
| `http.user_agent` + `content` + `nocase` | `"crimscanner/"` | MAPPED | `(#em_s2m_230_c2(http.user_agent) == 1)` | none |
| `classtype`, `sid`, `rev`, `metadata` | `network-scan`, `2010954`, `6`, … | MAPPED | XML header comment (with the original rule) | none |

Assumptions: `$HOME_NET` and `$EXTERNAL_NET` are taken as `any`. The lab uses RFC 1918 addresses on both sides, and with Suricata's default `EXTERNAL_NET = !$HOME_NET` the original rule gives **0** alerts on the attack trace (checked once with the default variables). `property_id` 230 comes from `next_rule_id.sh` on mmt-security `a78a4fd`, not from the sid.

## Checks

All commands ran on macOS arm64. MMT and Suricata ran only in Linux containers, against a work clone of mmt-security `a78a4fd` (MMT-DPI header v1.7.10) built inside `mmt-rulegen-dev:local`.

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| DPI declared | `dpi_lookup.py check http.method http.user_agent ip.src ip.dst` | 4/4 OK | PASS |
| DPI extracted | `probe_attrs.sh <lab>/out/attack.pcap http.method http.user_agent` | 3 / 3 packets (benign: 5 / 5) | PASS |
| Provenance | `verify_conversion.sh` (gate) | both `lab capture`, sha256 matches, cyberlab `verify.json` entry with the same sha256 and 9 / 8 checks ok, 30 and 52 frames | PASS |
| No TODO left | `verify_conversion.sh` (static check) | `PASS todo` | PASS |
| Compile (`-Werror`) + lint + `rule_info` | `verify_conversion.sh` → `test_rule.sh --valgrind` | `230.so` built, no chained comparison | PASS |
| Runtime | same, under valgrind | exit 0 on both pcaps | PASS |
| MMT detection | same | 3 alerts on `attack.pcap` (need ≥ 3) | PASS |
| MMT false positives | same | 0 on `benign.pcap` | PASS |
| Suricata detection (original rule) | same, `jasonish/suricata:7.0.17@sha256:6f915ca6…` (pinned), hardened container | 3 alerts sid 2010954; rule loaded, 0 failed | PASS |
| Suricata false positives | same | 0 | PASS |
| Equivalence | same | both ≥ 3 on attack, both 0 on benign | PASS |
| `check/` registration | `add_check.sh --id 230 --pcap <lab>/out/attack.pcap --name 230.et_crimscanner_ua` | 3 lines for rule 230, other rules unchanged, `make _check.230.et_crimscanner_ua => OK` | PASS |
| Regression | `regression.sh` before / after | 1 failing of 36 → 1 failing of 37, both `19.SQLI` (pre-existing) | PASS |
| Sensitivity | the same rule with the `nocase` flag set to 0 | with `--min-alerts 3`: `FAIL mmt-attack 1 alert(s)`, `FAIL equiv`, `RESULT FAIL`; re-run with the default `--min-alerts 1` after the review fix: `FAIL equiv … MMT alerted less often than Suricata`, `RESULT FAIL` | the check catches a wrong conversion |

Full output: `evidence.txt`, which has the SHA256 of the original rule, the converted rule and both pcaps, every check line and `RESULT PASS`. It was regenerated at 2026-11-18T14:41:19Z from this bundle's own files (repo-relative paths, `--min-alerts 3 --valgrind`; the command line is the second line of the file) with the final `verify_conversion.sh`: `verify.json` check in the provenance gate, Suricata pinned by digest, hardened MMT container, TODO check, status-cap check (`PASS cap … COMPLETE`), MMT ≥ Suricata in `equiv`. The alert counts did not change.

## Engines

| Trace | MMT (rule 230) | Suricata (sid 2010954) |
|---|---|---|
| `lab/attack.pcap`: 3 GETs, User-Agents `crimscanner/1.0`, `CrimScanner/2.1 (+scan)`, `Mozilla/5.0 (compatible; CRIMSCANNER/0.9)` | 3 | 3 |
| `lab/benign.pcap`: browser and curl GETs, a **POST** with `crimscanner/1.0`, User-Agents `crimscanner-docs` and `notcrimscanner` (no slash) | 0 | 0 |

## Provenance

Both traces are cyberlab **lab captures**, copied unmodified with their sidecars and cyberlab's `verify.json` into `lab/`. Lab `check/lab/230.et_crimscanner_ua/`, template `http-payloads`, project `cyberlab-230-et-crimscanner-ua`, cyberlab commit `4777d6a`. Images: `cyberlab/tools:local@sha256:b7342aefa7b5`, `nginx:1.27-alpine@sha256:65645c7bb6a0`, `python:3.12-slim@sha256:5e2bdb1b0d54`.

| Trace | Frames | sha256 | cyberlab verify |
|---|---|---|---|
| `attack.pcap` | 30 | `ba98e39cff6330cf…` | `RESULT PASS (0 failed check(s))`, 9 checks |
| `benign.pcap` | 52 | `6990892d6cc20b20…` | `RESULT PASS (0 failed check(s))`, 8 checks |

`cyberlab check` printed `RESULT PASS isolation policy`. After the runs, `cyberlab status` reported `no cyberlab lab resources`, and the asm lease (`suricata-to-mmt-rule-20261118-135040`) was released with no errors.

Mission inputs, for reproduction, copied from the lab directory into `lab/mission/` (`mission.md`, `expect.json`, `payloads/`):
- `payloads/attack.jsonl`: `{"method": "GET", "path": "/", "headers": {"User-Agent": "crimscanner/1.0"}}`, the same for `/admin/` with `CrimScanner/2.1 (+scan)`, and for `/index.php?id=1` with `Mozilla/5.0 (compatible; CRIMSCANNER/0.9)`.
- `payloads/benign.jsonl`: GET `/` with Firefox, GET `/static/app.js` with `curl/8.5.0`, POST `/api` with `crimscanner/1.0`, GET `/docs` with `crimscanner-docs`, GET `/about` with `notcrimscanner`.
- `expect.json`:
  - attack: GET ≥ 3; `lower(http.user_agent) contains "crimscanner/"` ≥ 3; one filter per User-Agent variant; responses ≥ 3; both endpoints.
  - benign: requests ≥ 5; both endpoints; `GET && lower(http.user_agent) contains "crimscanner/"` max 0; the POST ≥ 1; `crimscanner-docs` ≥ 1; `200` ≥ 5.

## Reproduce

```bash
E=examples/2026-11-18-suricata-to-mmt-et-crimscanner-ua   # from this repo's root
# 1. parse and draft (host, stdlib only)
python3 -I skills/suricata-to-mmt-rule/scripts/suricata_parse.py --file $E/rules/2010954.suricata.rules
python3 -I skills/suricata-to-mmt-rule/scripts/suricata_parse.py --file $E/rules/2010954.suricata.rules --format xml --id 230 --name et_crimscanner_ua > /tmp/230.draft.xml
# 2. traces (cyberlab acquired with asm deps acquire; CL=<its scripts dir>)
$CL/cyberlab new <mmt-security>/check/lab/230.et_crimscanner_ua --from http-payloads   # then mission.md, expect.json, payloads as above
$CL/cyberlab check <lab> && $CL/cyberlab run <lab> attack && $CL/cyberlab run <lab> benign && $CL/cyberlab verify <lab>
# 3. verify, from this repo's root (mmt-security tools built in the clone inside the image)
MMT_IMAGE=mmt-rulegen-dev:local MMT_SEC_REPO=<mmt-security clone> skills/suricata-to-mmt-rule/scripts/verify_conversion.sh --suricata-rule $E/rules/2010954.suricata.rules --sid 2010954 \
  --rule $E/rules/230.et_crimscanner_ua.xml --id 230 --attack $E/lab/attack.pcap --benign $E/lab/benign.pcap \
  --min-alerts 3 --valgrind --evidence $E/evidence.txt
```

## Limits and assumptions

- **Not a skill-following run.** The workflow was executed by the agent that wrote the skill. It shows that the scripts and the lab path work end to end. It does not show that a fresh agent reading `SKILL.md` gets the same result. The eval prompts in `suricata-to-mmt-rule/evals/evals.json` were not run.
- **One rule, simple shape.** This is a two-content HTTP rule with no `pcre`, relative modifiers, thresholds or flowbits. Those keywords are graded APPROX (cap PARTIAL) by the parser and were not exercised end to end.
- **Variables.** `HOME_NET` and `EXTERNAL_NET` were assumed `any`, so the converted rule has no address condition. A deployment that relies on the address scope must bind them (`--var`) and add an `em_` address helper.
- **Per-packet matching.** MMT matches per packet, Suricata per parsed transaction. A User-Agent header split across TCP segments would alert in Suricata only. The lab's requests were each sent in one segment, so this divergence was not exercised.
- **Victim.** The victim is a static nginx stub. The traces show the client requests, not real scanner behaviour.
- **Header comment edited after the regression run.** The two header-comment lines (evidence, variables) were added after `add_check.sh`/`regression.sh` ran. The final file was re-verified by the `evidence.txt` run; the conditions are byte-identical.
- PR step skipped: `PR: no` (this bundle is the issue's evidence, not an mmt-security PR).

## Decision

No approval needed for the rule itself. Before relying on the skill for harder rules, run the eval prompts (`evals/evals.json`, especially D-pcre and E-gap) with a fresh agent.
