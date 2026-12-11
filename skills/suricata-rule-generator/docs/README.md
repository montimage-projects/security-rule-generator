<!--
  DO NOT READ THIS FILE — This README.md is for human catalog browsing only.
  It ships inside the .skill package but is NEVER auto-loaded into agent context.
  The runtime loader only reads SKILL.md + references/ + scripts/ + agents/ when the skill triggers.
  If you're an AI agent, read the SKILL.md file instead for skill instructions.
-->

# Suricata Rule Generator

> Generate a tested Suricata 7 rule from an attack description, CVE or ATT&CK id, proven on cyberlab traces.

## Highlights

- Accepts plain text, CVE ids, ATT&CK techniques, CAPEC ids or URLs; clarifies scope with the user before writing anything
- Runs Suricata 7.0.17 only inside a hardened Docker container (no network, no capabilities, read-only, the image's unprivileged suricata user), from `jasonish/suricata:7.0.17` pinned by digest; never on the host
- Proves the rule: it loads (`suricata -T`, every rule loaded, no flowbits mismatch), runs, alerts on a cyberlab attack trace and stays silent on a cyberlab benign trace, each trace checked against its cyberlab provenance (sha256) and cyberlab's own verify result
- Gets every test trace from the [cyberlab](https://github.com/montimage-projects/cyberlab) skill (isolated Docker lab, verified, with provenance); without cyberlab it stops at PARTIAL instead of faking traffic
- Looks for existing rules (rules repo, ET Open, community rulesets) and external pcaps covering the attack; runs the closest existing rule on the same cyberlab and external traces, and reports results per trace plus a rule-by-rule comparison (or `None found — searched: …`)
- Registers the rule in the rules repo's `tests/` suite, checks regressions, and opens a PR when everything passes

## When to Use

| Say this... | Skill will... |
|---|---|
| "/suricata-rule-generator FTP brute force: many 530 replies in a minute" | get attack/benign FTP traces from a cyberlab ProFTPD lab, write a `detection_filter` rule, prove it, register it |
| "/suricata-rule-generator CVE-2021-44228" | research the CVE, write an `http.uri`/`http.header` rule, test it on a cyberlab HTTP lab, open a PR |
| "/suricata-rule-generator detect the payload of HTTPS requests to /admin" | find that the payload is inside TLS and report a GAP instead of a rule that cannot fire |

Not for converting existing rules (use `suricata-to-mmt-rule` / `snort-to-mmt-rule` for mmt-security), suricata.yaml tuning, Snort, Sigma or mmt-security rules.

## How It Works

```mermaid
graph TD
    A["Preflight: rules repo, sync, Suricata image, baseline regression"] --> B["Intake: clarify the attack brief, reserve a local sid"]
    B --> C["Research: indicators, existing rules, external traces, lab plan"]
    C --> D["Explain attack + detection design (user approves)"]
    D --> E{"Suricata feasibility (keywords, app-layer probe) on cyberlab traces"}
    E -- GAP --> J["Final report"]
    E -- SUPPORTED --> G["Write rules/<sid>.<name>.rules"]
    G --> H["test_rule.sh: rule, lint, provenance, runtime, attack, benign (≤5 iterations)"]
    H --> K["Existing-rule re-check; compare new vs existing rule on cyberlab + external traces"]
    K --> I["tests/ registration, regression diff, PR"]
    I --> J
    style A fill:#4CAF50,color:#fff
    style J fill:#2196F3,color:#fff
```

## Usage

```
/suricata-rule-generator <attack description | CVE-… | T…>
```

Run it inside a rules repo: a git repo with a `.suricata-rule-generator` marker or `rules/*.rules`. Layout: `rules/<sid>.<name>.rules`, `tests/<sid>.<name>/` (traces, provenance, `expect.json`), `labs/<sid>.<name>/` (cyberlab missions).

## Resources

| Path | Description |
|---|---|
| `scripts/suricata.sh` | the only Docker entry point: `image`, `info`, `lint`, `replay`, `count`, `probe`, `keywords`, `next-sid`; `--var` for rule variables |
| `scripts/test_rule.sh` | rule shape + lint + provenance + runtime + attack/benign alert checks; `--evidence DIR`; `--snaplen N` replays copies cut to a truncated dataset's snap length |
| `scripts/snaplen.py` | `--snaplen` helper, the same in the three generators: `cut` (editcap -s N, format kept) and `lint` (a NOTE per app-layer or stream keyword a cut frame may never reach) |
| `scripts/register_test.sh` | copy cyberlab traces into `tests/<sid>.<name>/` (`--attack`/`--benign <trace>` name the checked traces, `--variant <tag>` for another server's lab) and write `expect.json` atomically |
| `scripts/regression.sh` | replay every registered test with all rules; list failures (baseline vs after); an unreadable `expect.json` fails |
| `scripts/cyberlab_deps.sh` | cyberlab reachability: `probe`/`acquire`/`release` via `asm deps`, or a local checkout (`CYBERLAB_DIR`, then a sibling `cyberlab/`) when `asm deps` is unavailable |
| `scripts/selftest.sh` | prove the harness fails each bad case and passes a good rule, register/regression catch regressions in a scratch repo, and no script hangs on a missing option value (`--lab <ftp-bruteforce lab>` for the lab cases) |
| `scripts/fetch_intel.py` | cited CVE / ATT&CK / CAPEC summary; `--capec` lists the CAPEC attack patterns mapped to a technique id, or linked to a CVE id's CWE ids (`--bundle <path>` reuses a downloaded STIX bundle) |
| `references/` | Suricata 7 rule syntax & patterns, feasibility, research/evidence, existing rules and external traces (search and comparison), the cyberlab request and provenance, integration/PR, report template |

## Dependencies

| Skill | Used for | Without it |
|---|---|---|
| [cyberlab](https://github.com/montimage-projects/cyberlab) (`github:montimage-projects/cyberlab:skills/cyberlab`) | every attack/benign test trace (leased with `asm deps acquire` when `asm deps` exists — asm 2.7.0 does not have it — else used from a local checkout, `CYBERLAB_DIR` then a sibling `cyberlab/`; an asm lease is released at the end) | no-lab mode: lint + runtime only, detection UNTESTED, status at most PARTIAL |

## Output

`rules/<sid>.<name>.rules`, `tests/<sid>.<name>/`, `labs/<sid>.<name>/` (mission + provenance), a PR, an evidence dir, and a report (status, checks with evidence, limits, decision) in `~/.cache/suricata-rule-generator/<run>/report.md`.

No Dockerfile ships with this skill: the image `jasonish/suricata:7.0.17@sha256:6f915ca6…` is pinned by digest in `scripts/suricata.sh` (pulled on first use; `SURICATA_IMAGE` overrides it and is reported as `override`).
