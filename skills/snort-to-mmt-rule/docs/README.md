<!--
  DO NOT READ THIS FILE — This README.md is for human catalog browsing only.
  It ships inside the .skill package but is NEVER auto-loaded into agent context.
  The runtime loader only reads SKILL.md + references/ + scripts/ + agents/ when the skill triggers.
  If you're an AI agent, read the SKILL.md file instead for skill instructions.
-->

# Snort to MMT Rule

> Convert a Snort 3 (or Snort 2) rule into a tested mmt-security XML rule: keyword mapping, MMT-DPI check, compile, cyberlab traces replayed in Snort and MMT, PR.

## Highlights

- Parses Snort 3 rules: service rules (`alert http ( ... )`), sticky buffers, inline content modifiers (`content:"x",nocase,depth 4`), `http_header:field user-agent`, `|hex|` content and escapes. Every keyword is graded MAPPED, APPROX or GAP, with its mmt-security target and the best status it allows
- Snort 2 rules (`uricontent`, standalone `nocase;`, a buffer modifier after a content) are detected; `to_snort3.sh` converts them with `snort2lua` in the pinned Snort container
- Drafts the `rules/<id>.<name>.xml` file: description from `msg`, gid:sid/rev/classtype/original rule in the header comment, port/flag/size conditions, and compilable `em_` helpers for `nocase`/`depth`/`offset`/hex content. Untrusted rule text is escaped before it reaches C or XML
- Gets attack and benign traces only from a [cyberlab](https://github.com/montimage-projects/cyberlab) lab capture. The provenance sidecar (sha256, origin) and cyberlab's `verify.json` (same sha256, every check ok) are checked before anything runs
- Proves the conversion differentially. The original rule runs in Snort 3.7.3.0, through `snort-rule-generator`'s pinned and hardened `snort.sh` (lint, replay, count), and the converted rule runs in mmt-security. Both must alert on the attack trace, MMT at least as often as Snort, and both must stay silent on the benign trace
- Reuses the `mmt-rule-generator` workflow and scripts: DPI lookup, attribute probe, `-Werror` test, `check/` registration, regression, PR

## When to Use

| Say this... | Skill will... |
|---|---|
| "/snort-to-mmt-rule 'alert http ( msg:"MALWARE-CNC HttpBrowser ..."; http_header:field user-agent; content:"HttpBrowser/1.0",nocase; ... sid:42886; rev:4; )'" | map the User-Agent content to `http.user_agent`, generate the rule, capture a lab pair, replay both engines |
| "/snort-to-mmt-rule snort3-community.rules sid 1000" | convert one rule of a file; a `pcre` or `detection_filter` makes the result PARTIAL |
| "/snort-to-mmt-rule a Snort 2 rule with `uricontent`" | convert it to Snort 3 with `to_snort3.sh`, then continue |
| "/snort-to-mmt-rule a rule with `file_data` or `block`" | report the GAP rows and stop as BLOCKED unless you accept dropping them |

Not for writing new Snort rules (use `snort-rule-generator`), converting Suricata rules (use `suricata-to-mmt-rule`), or generating MMT rules from attack descriptions or CVEs (use `mmt-rule-generator`).

## How It Works

```mermaid
graph TD
    A["Preflight: sync, binaries, baseline regression, dependencies"] --> B["Intake: snort_parse.py (to_snort3.sh for Snort 2), rule id, variables"]
    B --> C["Research: msg, classtype, references, near misses"]
    C --> D{"Mapping table: MAPPED / APPROX / GAP"}
    D -- "GAP not accepted" --> J["Final report (BLOCKED)"]
    D --> E["Feasibility: dpi_lookup + cyberlab attack/benign lab capture + probe_attrs"]
    E --> F["Write rules/<id>.<name>.xml from the draft"]
    F --> G["verify_conversion.sh: provenance, TODO, MMT test_rule.sh, Snort lint + replay, equivalence (5 iterations max)"]
    G --> H["check/ registration, regression"]
    H --> J2["Final report, PR if authorised"]
    style A fill:#4CAF50,color:#fff
    style J2 fill:#2196F3,color:#fff
```

## Usage

```
/snort-to-mmt-rule <Snort rule text | rules file [sid N]>
```

## Resources

| Path | Description |
|---|---|
| `scripts/snort_parse.py` | parse a rule or a rules file; JSON mapping (`--format json`) or a draft XML rule (`--format xml --id N`) |
| `scripts/to_snort3.sh` | Snort 2 → Snort 3 with `snort2lua` in the pinned Snort container |
| `scripts/verify_conversion.sh` | provenance gate, TODO check, MMT `test_rule.sh` in `$MMT_IMAGE`, the original rule through `snort.sh` (lint, replay, count), equivalence, `--evidence` file |
| `scripts/cyberlab_deps.sh` | cyberlab reachability: `probe`/`acquire`/`release` via `asm deps`, or a local checkout (`CYBERLAB_DIR`, then a sibling `cyberlab/`) when `asm deps` is unavailable |
| `scripts/fetch_intel.py` | cited CVE / ATT&CK / CAPEC summary; `--capec` lists the CAPEC attack patterns mapped to a technique id, or linked to a CVE id's CWE ids (`--bundle <path>` reuses a downloaded STIX bundle) |
| `scripts/selftest.sh` | host-safe self-test of the scripts (no Docker) |
| `references/snort-mapping.md` | per-keyword mapping table, Snort 2 handling, status caps, expected divergences |
| `references/verification.md` | cyberlab mission, check list, Snort and MMT containers, evidence and report layout |

## Dependencies

| Skill | Used for | Without it |
|---|---|---|
| [cyberlab](https://github.com/montimage-projects/cyberlab) (`github:montimage-projects/cyberlab:skills/cyberlab`) | attack/benign lab captures with provenance (leased with `asm deps acquire` when `asm deps` exists — asm 2.7.0 does not have it — else used from a local checkout, `CYBERLAB_DIR` then a sibling `cyberlab/`; an asm lease is released at the end) | no crafted fallback: the rule is compiled, detection is UNTESTED, status at most PARTIAL |
| `mmt-rule-generator` (`github:montimage-projects/security-rule-generator:skills/mmt-rule-generator`, or the sibling directory) | `next_rule_id.sh`, `dpi_lookup.py`, `probe_attrs.sh`, `test_rule.sh`, `add_check.sh`, `regression.sh`, rule syntax and report references | the run stops in Step 0 |
| `snort-rule-generator` (`github:montimage-projects/security-rule-generator:skills/snort-rule-generator`, or the sibling directory) | `snort.sh` (pinned Snort 3.7.3.0 image, hardened container: lint, replay, count) and `snort2lua` | the run stops in Step 0 |

## Output

`rules/<id>.<name>.xml`, `check/pcap|expect/<id>.<name>.*`, `check/lab/<id>.<name>/` (mission, expectations, provenance), an evidence file from `verify_conversion.sh`, a report (status, original rule, mapping table, checks, MMT vs Snort counts, limits, decision) in `~/.cache/snort-to-mmt-rule/<run>/report.md`, and a PR when authorised.
