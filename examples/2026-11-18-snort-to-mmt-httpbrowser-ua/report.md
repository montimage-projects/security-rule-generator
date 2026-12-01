# Rule 230 — converted from Snort sid 1:42886: COMPLETE

`rules/230.mal_httpbrowser_ua.xml` detects the HttpBrowser RAT User-Agent in HTTP requests. On the same cyberlab lab capture, the original Snort 3 community rule and the converted rule both raise 4 alerts on the attack trace and 0 on the benign trace (`verify_conversion.sh` → `RESULT PASS`). The benign trace carries `HttpBrowser/1.0` in another header, in the URI and in a POST body, so it shows the conversion keeps Snort's `http_header:field user-agent` scope.

This is the end-to-end test of the `snort-to-mmt-rule` skill v1.0.0 (issue #11). The agent that wrote the skill ran the workflow step by step with the skill's scripts. It was not a fresh agent given only the skill, so it does not measure how well an unattended agent follows SKILL.md (see *Limits*).

## Original rule

Snort 3 Community Ruleset (`snort3-community-rules.tar.gz`, sha256 `6d098851c9df4e8e…`, downloaded 2026-11-18 from snort.org; `snort3-community.rules` line 3484). Copied verbatim in `rules/42886.snort.rules`. The ruleset is GPL v2: the rule, its conversion `rules/230.mal_httpbrowser_ua.xml` and the sensitivity mutants stay under GPL v2 (see `rules/NOTICE.md`, licence text in `rules/LICENSE-GPL-2.0.txt`); the rest of the repository is Apache-2.0.

```
alert http ( msg:"MALWARE-CNC HttpBrowser User-Agent outbound communication attmept"; flow:to_server,established; http_header:field user-agent; content:"HttpBrowser/1.0",fast_pattern,nocase; metadata:impact_flag red,ruleset community; service:http; classtype:trojan-activity; gid:1; sid:42886; rev:4; )
```

It is a Snort 3 service rule (no addresses or ports in the header) with a header-field buffer and the content modifiers inside the content option: syntax the Suricata converter does not read.

## How the rule detects it

Snort's `http_inspect` parses each request; the rule alerts when the value of the `User-Agent` header contains `HttpBrowser/1.0` in any case. The converted rule does the same per packet on MMT-DPI's `http.user_agent` attribute, through a generated case-insensitive `em_` helper, plus a second event that adds the IP pair to the alert.

The XML was produced by `snort_parse.py --format xml --id 230 --name mal_httpbrowser_ua`; the only edit was two header-comment lines (evidence, variables).

## Mapping

`python3 -I snort-to-mmt-rule/scripts/snort_parse.py --file rules/42886.snort.rules` → 17 MAPPED, 2 APPROX, 0 GAP, `status_cap` COMPLETE.

| Keyword | Value | Verdict | mmt-security | Cap |
|---|---|---|---|---|
| `action` | `alert` | MAPPED | `type_property="ATTACK"` | none |
| `proto` | `http` (service rule) | MAPPED | `http.*` (MMT-DPI dissector); any address and port | none |
| `msg` | `MALWARE-CNC HttpBrowser User-Agent outbound communication attmept` | MAPPED | property `description` | none |
| `flow` | `to_server,established` | APPROX | implied by the request-side `http.user_agent` | none |
| `http_header` | `field user-agent` | MAPPED | `http.user_agent` | none |
| `content` + `nocase`, `fast_pattern` | `"HttpBrowser/1.0"` | MAPPED | `(#em_sn2m_230_c1(http.user_agent) == 1)`; `fast_pattern` no-op | none |
| `service` | `http` | APPROX | `http.*` attributes (MMT-DPI classification) | none |
| `classtype`, `gid`, `sid`, `rev`, `metadata` | `trojan-activity`, `1`, `42886`, `4`, … | MAPPED | XML header comment (with the original rule) | none |

No variables in the header. `property_id` 230 comes from `next_rule_id.sh` on the work clone of mmt-security `a78a4fd`, not from the sid.

## How the attack works and how the rule detects it (added on 2026-11-27, after the run)

_Added for [#62](https://github.com/montimage-projects/security-rule-generator/issues/62), after the run: written from the rule files and this report, with sources limited to those already recorded in the repository. Each rule file gained a matching `Attack:` / `Signal:` / `Sources:` header comment; no rule logic changed._

The rule file `rules/230.mal_httpbrowser_ua.xml` gained this header comment after the run, so its SHA-256 changed from `578199c3cde98b82ccd606e17f59e2a9d8e8ff4f6c12c9d68664982273f32cf6` (the value recorded in `evidence.txt`) to `5fe5116be995a71408d4b374d9ebf6ac23fe4155383f06cc6429fe0edbe98f66`, then, with the `References:` line added on 2026-11-27 for #51, to `7c58999068d94c9e452ebd0da4c00992d89c2779760e1545ead92fa778378bd3`. Its rule logic is unchanged: with comments removed, all three versions are identical.

### Rules 230 and 42886 — HttpBrowser RAT User-Agent (command-and-control beacon)

**Attack.** HttpBrowser (also called Token Control) is a remote-access trojan used by Threat Group-3390 (APT27) and APT18, delivered for example through strategic web compromises or the CVE-2015-5119 Flash exploit. Once installed, it talks to its command-and-control server over HTTP or HTTPS. In cleartext HTTP its requests carry the User-Agent `HttpBrowser/1.0`.

**Signal.** HTTP request, client to server: the `User-Agent` header value contains `HttpBrowser/1.0`, in any case. One request is enough; there is no count or window. It is distinctive because browsers and common HTTP clients never send that User-Agent.

**Rule logic.** Snort sid 1:42886 is a service rule (`alert http`, any address and port) with `flow:to_server,established`, `http_header:field user-agent` and `content:"HttpBrowser/1.0",nocase` on the parsed, reassembled request. The converted mmt-security rule 230 is a single-packet `THEN` with delay 0: event 1 is `em_sn2m_230_c1(http.user_agent) == 1`, a case-insensitive substring search in MMT-DPI's User-Agent attribute (request side, so `flow` is implied), and event 2 (`ip.src != ip.dst`) adds the IP pair.

**Look-alikes.** Both engines gave 0 alerts on a benign trace that carries `HttpBrowser/1.0` in another header (`X-Client`), in the URI path and in a POST body, and the User-Agents `HttpBrowser/1.1` and `HttpBrowser 1.0`: both rules look only at the User-Agent value and need the exact version string. A legitimate tool that happened to send `HttpBrowser/1.0` would alert (not tested).

**Evasions.** HTTPS C2, which the malware supports, is invisible without decryption. Any change of the User-Agent string (another version, a browser string) evades both rules (`HttpBrowser/1.1` was not matched in the test). A User-Agent header split across TCP segments would alert in Snort only, because MMT matches per packet (not tested). Snort limits the rule to flows its wizard identifies as HTTP; MMT relies on MMT-DPI's HTTP classification on any port.

**Sources.**
- Attack: https://attack.mitre.org/software/S0070/ — ATT&CK entry for HTTPBrowser: malware using HTTP/HTTPS C2, used by Threat Group-3390 and APT18.
- Attack: https://www.sophos.com/en-us/research/threat-group-3390-targets-organizations-for-cyberespionage — TG-3390 delivers the HttpBrowser backdoor after strategic web compromises.
- Detection: https://www.snort.org/rule_docs/1-42886 — Talos documentation of the source Snort rule; known usage "attacks/scans seen in the wild".

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json
- CVE: none found — searched: this bundle's report.md and rule files, landing-page/data/attack-references.json


## Checks

All commands ran on macOS arm64. MMT and Snort ran only in Linux containers, against a work clone of mmt-security `a78a4fd` (MMT-DPI header v1.7.10) built inside `mmt-rulegen-dev:local`; Snort 3.7.3.0 ran in `snort-rule-generator/snort:3.7.3.0` (`e0064683beca`) through `snort-rule-generator/scripts/snort.sh`.

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| DPI declared | `dpi_lookup.py check http.user_agent ip.src ip.dst` | 3/3 OK | PASS |
| DPI extracted | `probe_attrs.sh <lab>/out/attack.pcap http.user_agent` | 4 packets (benign: 7) | PASS |
| Snort saw the traffic | `snort.sh probe lab/<trace>.pcap http_inspect` (`snort-probe.txt`) | attack `requests=4 responses=4 get_requests=3 post_requests=1`; benign `requests=7 responses=7` | PASS |
| Provenance | `verify_conversion.sh` (gate) | both `lab capture`, sha256 matches, cyberlab `verify.json` entry with the same sha256 and 10 / 11 checks ok, 42 and 72 frames | PASS |
| No TODO left | `verify_conversion.sh` (static check) | `PASS todo` | PASS |
| Status cap | `verify_conversion.sh` re-runs `snort_parse.py` on the original rule | `PASS cap … COMPLETE` | PASS |
| Compile (`-Werror`) + lint + `rule_info` | `verify_conversion.sh` → `test_rule.sh --valgrind` | `230.so` built, no chained comparison | PASS |
| Runtime | same, under valgrind | exit 0 on both pcaps | PASS |
| MMT detection | same | 4 alerts on `attack.pcap` (need ≥ 4) | PASS |
| MMT false positives | same | 0 on `benign.pcap` | PASS |
| Snort lint (original rule) | `snort.sh lint` | 1 rule loaded, text rules 220 = baseline 219 + 1 | PASS |
| Snort detection (original rule) | `snort.sh replay` + `count --sid 42886` | 4 alerts gid 1 sid 42886; 42 packets analyzed | PASS |
| Snort false positives | same | 0; 72 packets analyzed | PASS |
| Equivalence | same | both ≥ 4 on attack, MMT ≥ Snort, both 0 on benign | PASS |
| `check/` registration | `add_check.sh --id 230 --pcap <lab>/out/attack.pcap --name 230.mal_httpbrowser_ua` | 4 lines for rule 230, other rules unchanged, `make _check.230.mal_httpbrowser_ua => OK` | PASS |
| Regression | `regression.sh` before / after (`regression-*.txt`) | 1 failing of 36 → 1 failing of 37, both `19.SQLI` (pre-existing) | PASS |
| Sensitivity 1 | `sensitivity/230.nocase_off.xml` (the same rule, `nocase` 0), `--min-alerts 4` | `FAIL mmt-attack 2 alert(s) (need >= 4)`, `FAIL equiv … mmt 2 / snort 4`, `RESULT FAIL` (`sensitivity/nocase_off.evidence.txt`). At the default `--min-alerts 1` the same mutant also fails: `FAIL equiv … MMT alerted less often than Snort` | the check catches it |
| Sensitivity 2 | `sensitivity/230.payload.xml` (content searched in the whole packet payload instead of the User-Agent), `--min-alerts 4` | `FAIL mmt-benign 3 false-positive alert(s)`, `FAIL equiv`, `RESULT FAIL` (`sensitivity/payload.evidence.txt`) | the check catches it |

Full output: `evidence.txt` (command line on its second line, SHA256 of the original rule, the converted rule and both pcaps, every check line, `RESULT PASS`), regenerated at 2026-11-18T14:41:25Z from this bundle's own files with the final `verify_conversion.sh` (after the review fixes: status-cap check, `--snort3`, `$`-prefixed `--var`).

## Engines

| Trace | MMT (rule 230) | Snort (sid 1:42886) |
|---|---|---|
| `lab/attack.pcap`: GETs with User-Agents `HttpBrowser/1.0`, `httpbrowser/1.0`, `Mozilla/4.0 (compatible; HTTPBROWSER/1.0)` and a POST with `HttpBrowser/1.0` | 4 | 4 |
| `lab/benign.pcap`: browser and curl GETs; `HttpBrowser/1.0` in an `X-Client` header, in the URI path and in a POST body; User-Agents `HttpBrowser/1.1` and `HttpBrowser 1.0` | 0 | 0 |

## Beyond this rule

- **Whole community ruleset parsed:** all 4040 rules of `snort3-community.rules` go through `snort_parse.py` with no crash: 1506 COMPLETE, 2166 PARTIAL, 368 BLOCKED caps. All 3854 drafts that have at least one condition are well-formed XML; 186 have no mappable condition (every match keyword a GAP, e.g. `file_data`).
- **Drafts compile:** 60 drafts picked with a fixed seed (40 COMPLETE + 20 PARTIAL) were each compiled with `-Werror`, linted and loaded by `test_rule.sh` in the MMT container: 60/60 `RESULT PASS` (`compile-sample/results.txt`). The first run found two ICMP rules (sids 370, 382) whose drafts read `icmp.len`, which MMT-DPI does not have. Both parsers (this skill and `suricata-to-mmt-rule`) now cap ICMP payload contents at PARTIAL with a TODO and a draft that compiles.
- Compiling is not detection: only rule 230 above was replayed on traffic.

## Provenance

Both traces are cyberlab **lab captures**, copied unmodified with their sidecars and cyberlab's `verify.json` into `lab/`. Lab `check/lab/230.mal_httpbrowser_ua/`, template `http-payloads`, project `cyberlab-230-mal-httpbrowser-ua`, cyberlab commit `4777d6a` (acquired with `asm deps acquire`, lease released with no errors). Images: `cyberlab/tools:local@sha256:b7342aefa7b5`, `nginx:1.27-alpine@sha256:65645c7bb6a0`, `python:3.12-slim@sha256:5e2bdb1b0d54`.

| Trace | Frames | sha256 | cyberlab verify |
|---|---|---|---|
| `attack.pcap` | 42 | `ab99cced57abb4b6…` | `RESULT PASS (0 failed check(s))`, 10 checks |
| `benign.pcap` | 72 | `b66281f7a620963c…` | `RESULT PASS (0 failed check(s))`, 11 checks |

`cyberlab check` printed `RESULT PASS isolation policy`; after the runs `cyberlab status` reported `no cyberlab lab resources`. Mission inputs are in `lab/mission/` (`mission.md`, `expect.json`, `payloads/`).

## Reproduce

```bash
E=examples/2026-11-18-snort-to-mmt-httpbrowser-ua   # from this repo's root
# 1. parse and draft (host, stdlib only)
python3 -I skills/snort-to-mmt-rule/scripts/snort_parse.py --file $E/rules/42886.snort.rules
python3 -I skills/snort-to-mmt-rule/scripts/snort_parse.py --file $E/rules/42886.snort.rules --format xml --id 230 --name mal_httpbrowser_ua > /tmp/230.draft.xml
# 2. traces (cyberlab acquired with asm deps acquire; CL=<its scripts dir>)
$CL/cyberlab new <mmt-security>/check/lab/230.mal_httpbrowser_ua --from http-payloads   # then lab/mission/* as here
$CL/cyberlab check <lab> && $CL/cyberlab run <lab> attack && $CL/cyberlab run <lab> benign && $CL/cyberlab verify <lab>
# 3. verify (MMT tools built in the clone inside the image; Snort through ../snort-rule-generator)
MMT_IMAGE=mmt-rulegen-dev:local MMT_SEC_REPO=<mmt-security clone> skills/snort-to-mmt-rule/scripts/verify_conversion.sh \
  --snort-rule $E/rules/42886.snort.rules --sid 42886 --rule $E/rules/230.mal_httpbrowser_ua.xml --id 230 \
  --attack $E/lab/attack.pcap --benign $E/lab/benign.pcap --min-alerts 4 --valgrind --evidence $E/evidence.txt
```

## Limits and assumptions

- **Not a skill-following run.** The workflow was executed by the agent that wrote the skill. It shows that the scripts and the lab path work end to end. It does not show that a fresh agent reading `SKILL.md` gets the same result; the 8 prompts in `snort-to-mmt-rule/evals/evals.json` were not run.
- **One rule replayed, simple shape.** A single-content HTTP header rule. `pcre`, relative modifiers, `detection_filter`, `flowbits` and byte operations are graded APPROX (cap PARTIAL) and were not exercised end to end. The Snort 2 path (`to_snort3.sh`) was run on one hand-written rule only.
- **Per packet vs stream.** MMT matches per packet, Snort on reassembled, normalised HTTP. A User-Agent header split across TCP segments would alert in Snort only; the lab's requests were each sent in one segment.
- **Service vs ports.** Snort restricts a service rule to flows its wizard identifies as HTTP; the converted rule relies on MMT-DPI classifying HTTP (any port). Both saw the lab's port-80 traffic as HTTP.
- **Victim.** A static nginx stub; the traces show the client requests, not real HttpBrowser C2 traffic.
- **Licence.** The original rule, its conversion and the mutants are GPL v2 (Snort 3 Community Ruleset), kept as test data with `rules/NOTICE.md` and the licence text; keep both with them if you copy them elsewhere.
- PR step skipped: `PR: no` (this bundle is the issue's evidence, not an mmt-security PR).

## Decision

No approval needed (keeping the GPL v2 rule as test data was approved by the maintainer on 2026-11-18). Before relying on the skill for harder rules, run the eval prompts (`evals/evals.json`, especially D-snort2-input and E-gap-blocked) with a fresh agent.
