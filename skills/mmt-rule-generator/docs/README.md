<!--
  DO NOT READ THIS FILE — This README.md is for human catalog browsing only.
  It ships inside the .skill package but is NEVER auto-loaded into agent context.
  The runtime loader only reads SKILL.md + references/ + scripts/ + agents/ when the skill triggers.
  If you're an AI agent, read the SKILL.md file instead for skill instructions.
-->

# MMT Rule Generator

> Generate a tested mmt-security XML rule from an attack description, CVE or ATT&CK id: research, MMT-DPI check, compile, pcap/lab test, PR.

## Highlights

- Accepts plain text, CVE ids, ATT&CK techniques, CAPEC ids or URLs; clarifies scope with the user before writing anything
- Checks that MMT-DPI both **declares** and **actually extracts** every attribute the rule needs; drafts an mmt-dpi feature request (and optionally an issue on `montimage-projects/mmt-dpi`) when it does not
- Proves the rule: `-Werror` compile, generated-C lint, runtime run, ≥1 alert on attack traffic, 0 alerts on benign traffic, no new `check/` regression
- Gets attack/benign traces for every variant from the [cyberlab](https://github.com/montimage-projects/cyberlab) skill (isolated Docker lab, verified, with provenance) and also tests on evidence pcaps it finds (repo, public sources); without cyberlab, a variant an external pcap covers is tested on it and any other variant gets a crafted pcap labelled `crafted`
- Looks for existing mmt-security rules and external pcaps covering the attack; runs the closest existing rule on the same generated and external traces, and reports results per trace plus a rule-by-rule comparison (or `None found — searched: …`)
- Adds the `check/` regression test and opens a PR when everything passes; verifies the engine itself first so an environment fault is never reported as a rule bug

## When to Use

| Say this... | Skill will... |
|---|---|
| "/mmt-rule-generator CVE-2021-44228" | research the CVE, design a URI/header signature rule, test it on a Log4Shell pcap, open a PR |
| "/mmt-rule-generator T1110.001 SSH brute force" | design a multi-event correlation rule with a time window and back-references |
| "/mmt-rule-generator detect SSH-1 clients" | find that MMT-DPI does not dissect SSH fields and write the DPI request instead |

Not for Snort/Suricata/Sigma rules, MMT-DPI dissector code, or incident response.

## How It Works

```mermaid
graph TD
    A["Preflight: sync, binaries, baseline regression"] --> B["Intake: clarify the attack brief"]
    B --> C["Research: indicators, existing rules, external traces, lab plan"]
    C --> D["Explain attack + detection design (user approves)"]
    D --> E{"MMT-DPI feasibility"}
    E -- GAP --> F["DPI request .md (+ mmt-dpi issue)"]
    E -- SUPPORTED --> G["Write rules/<id>.<name>.xml"]
    G --> H["test_rule.sh: compile, lint, runtime, attack, benign (≤5 iterations)"]
    H --> K["Existing-rule re-check; compare new vs existing rule on generated + external traces"]
    K --> I["check/ test, regression diff, PR"]
    F --> J["Final report"]
    I --> J
    style A fill:#4CAF50,color:#fff
    style J fill:#2196F3,color:#fff
```

## Usage

```
/mmt-rule-generator <attack description | CVE-id | ATT&CK id | URL>
```

## Resources

| Path | Description |
|---|---|
| `scripts/test_rule.sh` | engine sanity pass on a stock pcap (stops as an environment error, never a rule bug) + isolated compile (`-Werror`) + lint + runtime + attack/benign alert checks; `--snaplen N` runs copies cut to a truncated dataset's snap length |
| `scripts/snaplen.py` | `--snaplen` helper, the same in the three generators: `cut` (editcap -s N, format kept) and `lint` (a NOTE per L7 attribute a cut frame may never reach) |
| `scripts/dpi_lookup.py` | look up protocols/attributes in `src/dpi/mmt_dpi.h` |
| `scripts/probe_attrs.sh` | show which attributes MMT-DPI really extracts from a pcap |
| `scripts/fetch_intel.py` | cited CVE / ATT&CK / CAPEC summary; `--capec` lists the CAPEC attack patterns mapped to a technique id, or linked to a CVE id's CWE ids (`--bundle <path>` reuses a downloaded STIX bundle instead of re-fetching) |
| `scripts/flow_metrics.py` | score a run's alerts at flow level against a labelled flow CSV (TP/FP/FN, precision, recall, F1; unmapped alerts counted separately; naive CSV timestamps read as UTC, `--ts-offset <hours>` corrects local-time datasets) |
| `scripts/regression.sh` | run every `check/` test, list failures (baseline vs after) |
| `scripts/next_rule_id.sh` | next free `property_id` (scans `rules/` and `check/`; `--series N` for the 230+ example series) |
| `scripts/add_check.sh` | register the rule in `check/pcap` + `check/expect` and verify `make _check` (warns on uncompiled rules; `--regen` refreshes a stale expect; `--benign` registers a benign trace such as a default-benign-set scenario, which must raise 0 alerts) |
| `scripts/cyberlab_deps.sh` | cyberlab reachability: `probe`/`acquire`/`release` via `asm deps`, or a local checkout (`CYBERLAB_DIR`, then a sibling `cyberlab/`) when `asm deps` is unavailable |
| `scripts/selftest.sh` | self-test of the scripts' guards — run after editing any script of this skill |
| `references/` | rule syntax & patterns, research sources, existing rules and external traces (search and comparison), the cyberlab request and provenance mapping, DPI gap process, integration/PR, report template |
| `assets/dpi-request-template.md` | mmt-dpi feature request template |

## Dependencies

| Skill | Used for | Without it |
|---|---|---|
| [cyberlab](https://github.com/montimage-projects/cyberlab) (`github:montimage-projects/cyberlab:skills/cyberlab`) | attack/benign lab captures for every variant (leased with `asm deps acquire` when `asm deps` exists — asm 2.7.0 does not have it — else used from a local checkout, `CYBERLAB_DIR` then a sibling `cyberlab/`; an asm lease is released at the end) | a variant an external trace covers is tested on that trace; any other variant gets a crafted pcap, labelled `crafted`, which for a window, rate, order or framing rule proves only the fields (detection timing UNTESTED, status at most PARTIAL) |

## Output

`rules/<id>.<name>.xml`, `check/pcap|expect/<id>.<name>.*`, optional `check/lab/<id>.<name>/` and `docs/dpi-requests/<id>.<name>.md`, a PR, and a report (status, checks with evidence, limits, decision) in `~/.cache/mmt-rule-generator/<id>.<name>/report.md`.
