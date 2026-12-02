# Architecture

How the skills, their scripts, `secrulegen`, the container image and the site fit together. For the `secrulegen` API see [api.md](api.md); for setup see [DEVELOPMENT.md](DEVELOPMENT.md).

## Overview

```mermaid
flowchart LR
  U[User] --> A["Agent<br/>(Claude Code, Pi, …)"]
  U --> S["secrulegen<br/>(Python API / CLI)"]
  S --> A2["deepagents / LangGraph agent"]
  A --> K["Skill<br/>SKILL.md + references/ + scripts/"]
  A2 --> K
  K --> E["Pinned Linux containers<br/>MMT · Snort 3.7.3.0 · Suricata 7.0.17"]
  K --> L["cyberlab labs<br/>(attack + benign traffic)"]
  E --> R["Run outputs<br/>rule, report.md, evidence"]
  L --> R
  R --> X["examples/YYYY-MM-DD-name/"]
  X --> C["landing-page<br/>rule catalog"]
```

A user asks an agent for a rule (an attack description, a CVE, an ATT&CK id, a rule to convert, or a complaint about a rule). The agent follows a skill's `SKILL.md` step by step and calls the skill's scripts, which run the engines only in pinned Linux containers and get lab traffic from cyberlab. The result is a rule plus a `report.md` with a status (COMPLETE, PARTIAL, BLOCKED, or WONT_FIX for reviews) and the evidence behind it. Real runs are kept as dated bundles under `examples/`, and the site turns those bundles into a public rule catalog.

`secrulegen` replaces the interactive agent with a LangGraph agent, so the same skills run headless from Python or the command line.

## Skill anatomy

Every skill under `skills/<name>/` has the same layout:

| Path | Role |
|---|---|
| `SKILL.md` | The workflow the agent follows, with its frontmatter (name, description, `version`) |
| `references/` | Reference material loaded on demand (rule syntax, report format, `attack-signal.md`, …) |
| `scripts/` | The skill's tools: test harness, Docker entry points, parsers, `check_attack_signal.py`, `cyberlab_deps.sh`, `selftest.sh` |
| `evals/evals.json` | Eval prompts with assertions |
| `assets/` | Templates and pinned Dockerfiles (for example `mmt-rule-generator`'s `dpi-request-template.md`) |
| `docs/README.md` | Human docs: inputs, outputs, options |
| `LICENSE` | The skill's own licence file |

The five generators and converters share a workflow of Steps 0–9: preflight, intake, research, explanation and design (the keyword mapping, for the converters), feasibility, writing the rule, test-and-improve (verify, for the converters), registration in the target repo's tests, final report, and an optional pull request. `mmt-rule-review` has Steps 0–8: preflight, input, fetch the original rule, reproduce the complaint, choose a fix, fix, verify, report and bundle, hand-off.

The converters and the reviewer do not duplicate the generators' tooling: `suricata-to-mmt-rule` and `mmt-rule-review` call `mmt-rule-generator`'s scripts, and `snort-to-mmt-rule` also calls `snort-rule-generator`'s `snort.sh`. They look for those skills next to themselves, then in `~/.agents/skills/`, then fetch them with `asm deps acquire` when asm is installed.

## Evidence model

A rule is only reported COMPLETE when the evidence supports it:

- **Traces.** An attack trace the rule must alert on, and a benign trace of the same protocol it must stay silent on. Lab traces come from cyberlab and keep a provenance file (`*.provenance.json` with the trace's sha256).
- **Compilation.** mmt-security rules compile with `-Werror`; Snort and Suricata rules load in the pinned engine.
- **Regression.** The rule is registered in the target repository's own test suite (`check/` for mmt-security, `tests/` for a Snort or Suricata rules repo) and the existing rules are rerun.
- **Attack and signal.** Each rule explains how the attack works and which network signal detects it, with sources and ATT&CK / CVE references, plus optional CAPEC references (`references/attack-signal.md`, a short header in the rule file), checked by `check_attack_signal.py`.
- **Harness self-checks.** Each skill's `selftest.sh` proves its scripts behave as documented, with stub engines.
- **Reviews.** `mmt-rule-review` adds a recall guard (a fix must not detect less on any attack trace), a regression diff against the other rules, and `check_bundle.sh`, a leak check on the published bundle.

When MMT-DPI cannot see a field the rule needs, `mmt-rule-generator` writes a request for the MMT-DPI maintainers from `assets/dpi-request-template.md` instead of a rule that can never fire.

## secrulegen internals

`src/secrulegen/` is a thin runner around the skills. It reads the `SKILL.md` folders as they are and never rewrites them.

| Module | Role |
|---|---|
| `skills.py` | Skill discovery: `--skills`, `$SECRULEGEN_SKILLS_DIR`, `/skills` (the image), the source checkout, then the copy packaged in the wheel (`secrulegen/_skills`) |
| `graph.py` | `build_graph`: the compiled LangGraph graph built with deepagents |
| `agent.py` | `RuleAgent`, the public entry point: streaming, continuation nudges, a SQLite checkpoint per run (`secrulegen-checkpoints.sqlite`) |
| `models.py` | Resolves `PROVIDER:MODEL` (Anthropic, OpenAI-compatible, Ollama) with `max_tokens` and `request_timeout`; no provider is hard-coded |
| `guard.py` | The shell backend: an allow-listed environment and a gate on push, pull-request and issue commands |
| `hitl.py` | Questions and approvals: the `ask_user` tool, `WAITING` runs and `resume` |
| `verify.py` | The runner's own checks of a reported COMPLETE (`checked_status`) |
| `result.py`, `events.py` | `RunResult`, its JSON form, the `report.md` parser and exit codes; stream events |
| `doctor.py` | Environment checks matching the skills' Step 0 preflight |
| `evals.py` | Runs each skill's `evals/evals.json` across models |
| `webtools.py` | `fetch_url`, and `web_search` when `TAVILY_API_KEY` is set |
| `testing.py` | A scripted chat model for tests and offline examples |
| `cli.py` | The `secrulegen` command, built only on the public API |

The public API is `secrulegen.__all__` plus `secrulegen.testing`, the CLI, the JSON result fields and the exit codes; it follows semantic versioning. Everything else is internal ([api.md, *Stability*](api.md#stability)).

## Security model

- **The container is the sandbox.** The agent's shell is a plain local shell, so `secrulegen` is meant to run in the container image, one run per container.
- **Skills are read-only.** The agent's file tools cannot write under the skills directories, and in the image `/skills` belongs to root while the agent runs as `agent`.
- **No push without approval.** Unattended runs never push, open a pull request or file an issue; interactive runs ask first. The image has no GitHub credentials and an unauthenticated `gh`.
- **Secrets stay out of the shell.** The agent shell gets an allow-listed environment; variables named like keys or tokens are refused.
- **The Docker socket is optional and powerful.** Mounting it lets labs run, and gives the container root on the host.

Details: [api.md, *Safety*](api.md#safety) and [SECURITY.md](../SECURITY.md).

## Landing-page pipeline

`landing-page/scripts/build-catalog.mjs` reads `examples/*/rules/` (and `rules-*` / `*-rules` dirs), each run's `report.md`, the run table in `examples/README.md` and `landing-page/data/attack-references.json`. It writes `src/generated/catalog.json`, copies each rule file and its licence notice to `public/rules/`, and records each rule's run folder URL on GitHub, where the traces, full report, logs and provenance live. A `LEAKS` check stops the build when the catalog would publish host paths or other run detail. The pages are then prerendered (`scripts/prerender.mjs`) and checked (`scripts/check-dist.mjs`). `.github/workflows/pages.yml` runs the build on `main` and deploys `dist/` to GitHub Pages.

## Key design decisions

- **Exact dependency pins.** deepagents, LangGraph and LangChain are pinned to exact versions (`pyproject.toml`, `uv.lock`) because deepagents changes its wiring between releases.
- **Engines only in Linux containers.** MMT does not build on macOS; Snort (3.7.3.0) and Suricata (7.0.17) run in pinned images. Every result can be rerun on the same versions.
- **Skills packaged verbatim.** The wheel includes `skills/` as is, so an installed `secrulegen` runs the same skills as the checkout.
- **Independent versions.** Each skill has its own version; the project version (`pyproject.toml`) tracks `secrulegen` and the site.
