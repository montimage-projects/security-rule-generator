<!--
  DO NOT READ THIS FILE — This README.md is for human catalog browsing only.
  It ships inside the .skill package but is NEVER auto-loaded into agent context.
  The runtime loader only reads SKILL.md + references/ + scripts/ + agents/ when the skill triggers.
  If you're an AI agent, read the SKILL.md file instead for skill instructions.
-->

# Suricata to MMT Rule

> Convert a Suricata rule into a tested mmt-security XML rule: keyword mapping, MMT-DPI check, compile, cyberlab traces replayed in both engines, PR.

## Highlights

- Parses a Suricata rule (header, options, `|hex|` content, escapes, sticky and legacy buffers) and grades every keyword MAPPED, APPROX or GAP with its mmt-security target and the best status it allows
- Drafts the `rules/<id>.<name>.xml` file: description from `msg`, sid/rev/classtype/original rule in the header comment, port/flag/size conditions, and compilable `em_` helpers for `nocase`/`depth`/`offset`/`startswith`/`endswith`/hex content
- Gets attack and benign traces only from a [cyberlab](https://github.com/montimage-projects/cyberlab) lab capture, checked against the provenance sidecar (sha256, origin) and cyberlab's `verify.json` (same sha256, every check ok) before anything runs
- Proves the conversion differentially: the original rule in a hardened Suricata container and the converted rule in mmt-security must both alert on the attack and both stay silent on the benign trace
- Reuses the `mmt-rule-generator` workflow and scripts (DPI lookup, attribute probe, `-Werror` test, `check/` registration, regression, PR)

## When to Use

| Say this... | Skill will... |
|---|---|
| "/suricata-to-mmt-rule 'alert http ... (msg:"ET SCAN ..."; ... sid:2010954; rev:6;)'" | map the method and User-Agent contents, generate the rule, capture a lab pair, replay both engines |
| "/suricata-to-mmt-rule emerging-web.rules sid 2016953" | convert one rule of a file; a `pcre` or `distance` keyword makes the result PARTIAL |
| "/suricata-to-mmt-rule a rule with `file.data` or `drop`" | report the GAP rows and stop as BLOCKED unless you accept dropping them |

Not for writing new Suricata rules, converting Snort rules, or generating MMT rules from attack descriptions or CVEs (use `mmt-rule-generator`).

## How It Works

```mermaid
graph TD
    A["Preflight: sync, binaries, baseline regression, dependencies"] --> B["Intake: suricata_parse.py, rule id, variables"]
    B --> C["Research: msg, classtype, references, near misses"]
    C --> D{"Mapping table: MAPPED / APPROX / GAP"}
    D -- "GAP not accepted" --> J["Final report (BLOCKED)"]
    D --> E["Feasibility: dpi_lookup + cyberlab attack/benign lab capture + probe_attrs"]
    E --> F["Write rules/<id>.<name>.xml from the draft"]
    F --> G["verify_conversion.sh: provenance, MMT test_rule.sh, Suricata replay, equivalence (5 iterations max)"]
    G --> H["check/ registration, regression"]
    H --> J2["Final report, PR if authorised"]
    style A fill:#4CAF50,color:#fff
    style J2 fill:#2196F3,color:#fff
```

## Usage

```
/suricata-to-mmt-rule <Suricata rule text | rules file [sid N]>
```

## Resources

| Path | Description |
|---|---|
| `scripts/suricata_parse.py` | parse a rule or a rules file; JSON mapping (`--format json`) or a draft XML rule (`--format xml --id N`) |
| `scripts/verify_conversion.sh` | provenance gate, MMT `test_rule.sh` in `$MMT_IMAGE`, the original rule in Suricata, equivalence, `--evidence` file |
| `scripts/cyberlab_deps.sh` | cyberlab reachability: `probe`/`acquire`/`release` via `asm deps`, or a local checkout (`CYBERLAB_DIR`, then a sibling `cyberlab/`) when `asm deps` is unavailable |
| `scripts/fetch_intel.py` | cited CVE / ATT&CK / CAPEC summary; `--capec` lists the CAPEC attack patterns mapped to a technique id, or linked to a CVE id's CWE ids (`--bundle <path>` reuses a downloaded STIX bundle) |
| `scripts/selftest.sh` | host-safe self-test of both scripts (no Docker) |
| `references/suricata-mapping.md` | per-keyword mapping table, status caps, expected divergences |
| `references/verification.md` | cyberlab mission, check list, MMT image, evidence and report layout |

## Dependencies

| Skill | Used for | Without it |
|---|---|---|
| [cyberlab](https://github.com/montimage-projects/cyberlab) (`github:montimage-projects/cyberlab:skills/cyberlab`) | attack/benign lab captures with provenance (leased with `asm deps acquire` when `asm deps` exists — asm 2.7.0 does not have it — else used from a local checkout, `CYBERLAB_DIR` then a sibling `cyberlab/`; an asm lease is released at the end) | no crafted fallback: the rule is compiled, detection is UNTESTED, status at most PARTIAL |
| `mmt-rule-generator` (`github:montimage-projects/security-rule-generator:skills/mmt-rule-generator`, or the sibling directory) | `next_rule_id.sh`, `dpi_lookup.py`, `probe_attrs.sh`, `test_rule.sh`, `add_check.sh`, `regression.sh`, rule syntax and report references | the run stops in Step 0 |

## Output

`rules/<id>.<name>.xml`, `check/pcap|expect/<id>.<name>.*`, `check/lab/<id>.<name>/` (mission, expectations, provenance), an evidence file from `verify_conversion.sh`, a report (status, original rule, mapping table, checks, MMT vs Suricata counts, limits, decision) in `~/.cache/suricata-to-mmt-rule/<run>/report.md`, and a PR when authorised.
