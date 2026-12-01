# User guide

For detection engineers who want a tested network detection rule from an attack description, a CVE, an ATT&CK id or an existing rule, using an agent (Claude Code, Pi or similar) or `secrulegen` headless. This guide is a map: each section links to the detailed docs.

## Pick a skill

| You have | Skill | You get |
|---|---|---|
| An attack description, CVE or ATT&CK id, and want an mmt-security rule | `mmt-rule-generator` | A tested mmt-security XML rule |
| The same, and want a Snort 3 rule | `snort-rule-generator` | A tested Snort 3 rule |
| The same, and want a Suricata 7 rule | `suricata-rule-generator` | A tested Suricata 7 rule |
| A Suricata rule | `suricata-to-mmt-rule` | The equivalent mmt-security XML rule |
| A Snort 3 (or Snort 2) rule | `snort-to-mmt-rule` | The equivalent mmt-security XML rule |
| A complaint about an mmt-security rule (false positive or missed attack) | `mmt-rule-review` | An audited fix and a measured review bundle |

The converters and the reviewer reuse the generators' scripts, so install all six skills together (README, *Install* and *Dependencies*). Each skill's `skills/<name>/docs/README.md` covers its inputs, outputs and options.

## Before you start

- **Docker.** MMT, Snort and Suricata only run inside Linux containers that the skills build and pin.
- **cyberlab** for lab traffic: `npx skills add montimage-projects/cyberlab --skill cyberlab` or `asm install github:montimage-projects/cyberlab --path skills/cyberlab`. Without `asm deps`, the skills use a local checkout: `CYBERLAB_DIR` first, then a `cyberlab/` directory next to the target repository.
- **A target repository.** An mmt-security checkout for the `mmt-*` skills and the converters; a rules repository with `rules/`, `tests/` and `labs/` for the Snort and Suricata generators.

## Run it in an agent

Start the agent inside the target repository and type the skill's command with its input:

```text
/mmt-rule-generator CVE-2021-44228
/snort-rule-generator SSH brute force against OpenSSH
/suricata-to-mmt-rule <rules file> sid 2010954
/mmt-rule-review review and fix the rule 56, there are so many false positive
/mmt-rule-review report.json
```

- `mmt-rule-review` also takes a JSON feedback report; the schema and two examples are in `skills/mmt-rule-review/assets/` (`rule-feedback.schema.json`, `rule-feedback.minimal.json`, `rule-feedback.example.json`).
- **Interactive or unattended.** When you are there to answer, the skill asks its questions and asks you to approve the design. When no one can answer, it logs each question with its recommended answer to `$WORK/questions.md`, uses that answer and goes on.
- **Pull requests and issues are opt-in.** A skill pushes, opens a pull request or files an issue only when the brief says `PR: yes` or `Issue: yes`, and even then asks for confirmation right before doing it. Unattended runs never do.

## Run it headless

`secrulegen` runs the same skills without an interactive agent:

```bash
uv tool install .      # or: pipx install .  (Python 3.11 or later)
secrulegen doctor      # what is missing on this machine
secrulegen run mmt-rule-generator CVE-2021-44228 --unattended --json \
  --model ollama:<tag> --checkout ~/mmt-security
secrulegen resume --work <work dir> --answer "<answer>"   # continue a WAITING run
```

MMT builds on Linux only, so on macOS or Windows use the container image ([DEPLOYMENT.md](DEPLOYMENT.md#container-image)). Models, run modes, the Python API and every option: [api.md](api.md).

## Read the result

The first line of `report.md` gives the status:

| Status | Meaning | `secrulegen` exit code |
|---|---|---|
| COMPLETE | Every check passed | 0 |
| PARTIAL | A rule was delivered, but at least one check could not be proven; the report says which and why | 1 |
| BLOCKED | The run stopped before it could prove a rule (for example MMT-DPI cannot see a field the rule needs) | 2 |
| WONT_FIX | `mmt-rule-review` only: no fix could be proven, the rule is left unchanged | 3 |

`secrulegen` adds `NO_REPORT` (4), `ERROR` (5) and `WAITING` (6). For `mmt-rule-generator` it also checks a reported COMPLETE itself (compile, attack-signal check, Checks table, Docker) and reports a `checked_status` of PARTIAL when one of those checks fails ([api.md, *Result, statuses and exit codes*](api.md#result-statuses-and-exit-codes)).

Every rule explains the attack it detects. The report's *How the attack works…* section and `$WORK/attack-signal.md` give the attack, the network signal, the rule logic, benign look-alikes, evasions, sources and ATT&CK / CVE references. The rule file carries a short `Attack:` / `Signal:` / `Sources:` / `References:` header. Format: `skills/<name>/references/attack-signal.md`.

## Where the files land

- **The work dir (`$WORK`)**: `brief.md` (intake and assumptions), `research.md` (sources, indicators, existing rules), `attack-signal.md`, `questions.md` (unattended runs), test logs and `report.md`.
- **The target repository**: the new rule (`rules/<id>.<short_name>.xml` for mmt-security) and its registration in the repository's tests (`check/` for mmt-security).
- **Review bundles**: `mmt-rule-review` writes its bundle under the checkout's `examples/`.

The layout of a kept run bundle is described in [examples/README.md](../examples/README.md).

## Worked examples

- Generator: [`examples/2026-11-16-danfoss-storeview-auth-bypass/`](../examples/2026-11-16-danfoss-storeview-auth-bypass/) (mmt-security rule from an advisory).
- Three engines from one CVE: [`examples/2026-11-20-cisco-expressway-cve-2026-76466/`](../examples/2026-11-20-cisco-expressway-cve-2026-76466/).
- Converter: [`examples/2026-11-18-suricata-to-mmt-et-crimscanner-ua/`](../examples/2026-11-18-suricata-to-mmt-et-crimscanner-ua/).
- Review: [`examples/2026-11-24-review-rule56-syn-flood/`](../examples/2026-11-24-review-rule56-syn-flood/).
- Headless run with `secrulegen`: [`examples/2026-11-26-secrulegen-ftp-password-guessing/`](../examples/2026-11-26-secrulegen-ftp-password-guessing/).

The rule catalog of the landing page (built from [`landing-page/`](../landing-page/)) lists every rule from these runs, with a link to each run folder.

## Troubleshooting

- **Something is missing.** Run `secrulegen doctor`: it lists each missing piece (Docker, MMT-DPI, the checkout's engine binaries, cyberlab) with a fix.
- **The run is PARTIAL with untested variants.** Without a reachable Docker daemon, cyberlab labs cannot start, so the run is at most PARTIAL. In the container image this is the default; see the Docker-socket notes in [DEPLOYMENT.md](DEPLOYMENT.md#security-notes).
- **BLOCKED on a DPI gap.** MMT-DPI does not expose a field the rule needs. `mmt-rule-generator` writes a request for the MMT-DPI maintainers (`docs/dpi-requests/<id>.<short_name>.md` in the checkout) instead of a rule that can never fire.
- **A bug in a skill.** Open an issue with the bug report template (skill name and version, input, status line, engine).
