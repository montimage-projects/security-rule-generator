<p align="center">
  <img src="assets/logo/logo-banner.svg" alt="SecRuleGen" width="360">
</p>

# security-rule-generator

**Network-detection rules that come with their own proof: written, converted or fixed, then replayed on lab traffic.**

[![CI](https://github.com/montimage-projects/security-rule-generator/actions/workflows/ci.yml/badge.svg)](https://github.com/montimage-projects/security-rule-generator/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/montimage-projects/security-rule-generator)](https://github.com/montimage-projects/security-rule-generator/releases)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)

Agent skills that write **tested** network-detection rules for [mmt-security](https://github.com/montimage/mmt-security), Snort 3 and Suricata 7, convert Snort and Suricata rules into mmt-security rules, and review existing mmt-security rules against a complaint. Run them [three ways](#three-ways-to-run-it): as skills in your coding agent, from the `secrulegen` command line, or through its Python API inside your own agent workflow. Five share one workflow (Steps 0–9: preflight, intake, research, design, feasibility, write, test, integrate, report, PR) and get their test traffic from the [cyberlab](https://github.com/montimage-projects/cyberlab) skill; `mmt-rule-review` runs its own Steps 0–8 (preflight, input, fetch original, audit, review, fix, verify, report, hand-off). Project release history: [CHANGELOG.md](CHANGELOG.md) (project releases are versioned independently of the per-skill versions in the table below).

| Skill | Version | What it does |
|---|---|---|
| [`mmt-rule-generator`](skills/mmt-rule-generator/) | 1.13.0 | Attack description, CVE or ATT&CK id → mmt-security XML rule |
| [`snort-rule-generator`](skills/snort-rule-generator/) | 1.5.0 | Attack description, CVE or ATT&CK id → Snort 3 rule |
| [`suricata-rule-generator`](skills/suricata-rule-generator/) | 1.5.0 | Attack description, CVE or ATT&CK id → Suricata 7 rule |
| [`suricata-to-mmt-rule`](skills/suricata-to-mmt-rule/) | 1.3.0 | Suricata rule → mmt-security XML rule |
| [`snort-to-mmt-rule`](skills/snort-to-mmt-rule/) | 1.3.0 | Snort 3 (or Snort 2) rule → mmt-security XML rule |
| [`mmt-rule-review`](skills/mmt-rule-review/) | 1.3.0 | Complaint about an mmt-security rule → audited fix + measured review bundle |

## Features

- **Tested, not just written.** Every rule is compiled or linted, then replayed on attack and benign traces; a run reports COMPLETE only when the evidence holds.
- **Three engines.** mmt-security XML, Snort 3.7.3.0 and Suricata 7.0.17, each run only in pinned Linux containers.
- **Conversion with proof.** Snort and Suricata rules become mmt-security rules, with both engines replayed on the same traces.
- **Rule review.** A false-positive or missed-attack complaint becomes a fix with a recall guard and a regression diff over the rest of the suite.
- **Every rule explains itself.** Attack, network signal, sources and ATT&CK/CVE references (plus CAPEC attack patterns when one fits), checked by `check_attack_signal.py`.
- **Lab traffic from cyberlab**, with checked provenance on every lab trace.
- **Three ways to run.** As skills in any agent that loads skill folders, or headless with `secrulegen`: a command-line tool and a Python API on LangGraph that work with Anthropic, OpenAI-compatible servers (vLLM) or Ollama.

## Three ways to run it

All three run the same `SKILL.md` workflow and end with the same rule, `report.md` and evidence. Docker is needed in every case: MMT, Snort and Suricata only run inside Linux containers.

| Way | Best for | Start a run | You get back | Details |
|---|---|---|---|---|
| **Agent skill** | Working in Claude Code, Pi or any agent that loads skill folders | `/mmt-rule-generator CVE-2021-44228` | The rule, `report.md` and evidence in the repo you started the agent in | [Quick start](#quick-start), [Install](#install) |
| **Command line** | Scripts, CI jobs and batch runs, with no interactive agent | `secrulegen run mmt-rule-generator CVE-2021-44228 --json --model ollama:<tag>` | The same files, a JSON result on stdout and one exit code per status | [Command line](#command-line) |
| **Python API** | Your own agent, pipeline or LangGraph application | `RuleAgent(...).run("mmt-rule-generator", "CVE-2021-44228")`, or `build_graph()` as a graph node | A `RunResult` (status, rule paths, evidence, checks) and a stream of step events | [Python API](#python-api) |

Anything that can start a process can drive the command line; Python code can call the API directly. There is no HTTP server: to call SecRuleGen from a workflow in another language, run `secrulegen run … --json` as a tool.

## How it works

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

A skill's `SKILL.md` drives the agent; its scripts run the engines in pinned containers on cyberlab traffic, and real runs are kept as dated bundles in `examples/`. More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

<!-- TODO(maintainer): add a screenshot or GIF of a skill run (prompt → report). Candidate: the root Dafoss-attack-input-output.png, once its host paths are blurred and it is moved to assets/. -->

## Quick start

As an agent skill, with Docker running (no agent? see [Command line](#command-line)):

```bash
git clone https://github.com/montimage/mmt-security ~/mmt-security                  # the target repo for the mmt skills
npx skills add montimage-projects/security-rule-generator --skill '*' -a claude-code -g -y   # the six skills
npx skills add montimage-projects/cyberlab --skill cyberlab -a claude-code -g -y    # lab traffic
cd ~/mmt-security && claude                                                          # start your agent in the target repo
```

Then type `/mmt-rule-generator CVE-2021-44228`. The run ends with a rule, a `report.md` and its evidence. The [user guide](docs/USER_GUIDE.md) walks through the other skills and how to read the result.

## Install

You can install the skills with either [`npx skills`](https://www.npmjs.com/package/skills) (Node.js 22.20 or later) or [`asm`](https://github.com/luongnv89/asm) (agent-skill-manager). Both find every skill under `skills/`.

### With npx

```bash
# Pick skills and agents interactively (installs into the current project)
npx skills add montimage-projects/security-rule-generator

# List the skills in the repo without installing
npx skills add montimage-projects/security-rule-generator --list

# One skill, for Claude Code, available in every project (-g)
npx skills add montimage-projects/security-rule-generator --skill mmt-rule-generator -a claude-code -g

# All six skills, for Claude Code, available in every project
npx skills add montimage-projects/security-rule-generator --skill '*' -a claude-code -g -y
```

### With asm

```bash
# All six skills, for Claude Code, available in every project
asm install github:montimage-projects/security-rule-generator --all -p claude -s global -y

# One skill
asm install github:montimage-projects/security-rule-generator --path skills/mmt-rule-generator -p claude -s global
```

Use `-s project` to install into the current project's `.claude/skills/` instead, and `-p all` to install for every supported agent.

### Dependencies

- **cyberlab** gives every skill its lab traffic: `npx skills add montimage-projects/cyberlab --skill cyberlab` or `asm install github:montimage-projects/cyberlab --path skills/cyberlab`. At run time the skills lease it with `asm deps` when the subcommand exists (asm 2.7.0 does not have it); otherwise they use a local checkout — `CYBERLAB_DIR` first, then a `cyberlab/` directory next to the pinned repository.
- **The converters and the reviewer reuse the generators' scripts.** `suricata-to-mmt-rule` needs `mmt-rule-generator`; `snort-to-mmt-rule` needs `mmt-rule-generator` and `snort-rule-generator`; `mmt-rule-review` needs `mmt-rule-generator` (its compile/replay environment and research scripts). They look for them next to themselves, then in `~/.agents/skills/`, then fetch them for the run with `asm deps acquire` if asm is installed. The simplest setup is to install all six skills together.
- **Docker.** MMT, Snort and Suricata only run inside Linux containers that the skills build and pin.

### Run

Start your agent inside the repository the skill works on (an mmt-security checkout for the `mmt` skills, a rules repo with `rules/`, `tests/` and `labs/` for the Snort and Suricata generators) and type `/<skill-name>`, for example `/mmt-rule-generator CVE-2021-44228`. Each skill's `docs/README.md` covers its inputs, outputs and options.

## Command line and Python API

`secrulegen` runs the same skills without an interactive coding agent: a command-line tool and a Python API built on LangGraph with [LangChain Deep Agents](https://docs.langchain.com/oss/python/deepagents/skills). It reads the `skills/` folders as they are, writes the same `report.md` a coding agent would, and works with any LLM provider that LangChain supports. [docs/api.md](docs/api.md) is the full reference.

### Command line

```bash
uv tool install .          # or: pipx install .   (Python 3.11 or later; not on PyPI, run from a clone)
secrulegen list            # the six skills: name, version, description
secrulegen doctor          # what is missing on this machine, with a fix hint for each item
secrulegen run mmt-rule-generator CVE-2021-44228 --unattended --json \
  --model ollama:<tag> --checkout ~/mmt-security
```

**Models.** `--model` (or `SECRULEGEN_MODEL`) takes `PROVIDER:MODEL`; no model is built in.

| Provider | Example |
|---|---|
| Anthropic | `--model anthropic:<model-id> --api-key-file /run/secrets/anthropic.key` (or `ANTHROPIC_API_KEY`) |
| vLLM, or another OpenAI-compatible server | `--model openai:<served-model-name> --base-url http://vllm:8000/v1 --context-window 32768` |
| Ollama | `--model ollama:<tag> --num-ctx 32768`, with `OLLAMA_HOST` or `--base-url` for the server |

**Configuration.** The model and path options also read environment variables: `SECRULEGEN_MODEL`, `SECRULEGEN_BASE_URL`, `SECRULEGEN_API_KEY_FILE`, `SECRULEGEN_CHECKOUT`, `SECRULEGEN_WORK`, `SECRULEGEN_SKILLS_DIR` and others; `TAVILY_API_KEY` enables web search, and `MMT_DPI_DIR` and `CYBERLAB_DIR` are passed to the skills. A command-line option wins over its variable. The full table is in [docs/api.md](docs/api.md#environment-variables).

**Run modes.** `--unattended` (the default with `--json`) is the skills' unattended mode: each question goes to `$WORK/questions.md` with the recommended answer, which is used, and the run never pushes, opens a pull request or files an issue. `--interactive` asks each question on the terminal, the Step 3 design approval among them, and asks again before any push, pull request or issue. A run left waiting continues with `secrulegen resume`. The exit code gives the result: 0 COMPLETE, 1 PARTIAL, 2 BLOCKED, 3 WONT_FIX, 4 no report, 5 error, 6 waiting for an answer, 64 usage error.

### Python API

The CLI is a thin layer over it:

```python
from secrulegen import RuleAgent

agent = RuleAgent(model="ollama:<tag>", checkout="~/mmt-security", mode="unattended")
result = agent.run("mmt-rule-generator", "CVE-2021-44228")
print(result.status, result.rules, result.report_path)
```

- `result` is a `RunResult`: `status`, `rules`, `report_path`, `evidence`, `checks`, `checked_status`, `exit_code`; `result.to_dict()` is exactly what `secrulegen run --json` prints. `arun()` is the awaitable form.
- `agent.stream(skill, input)` yields a `StepEvent` for each skill step, shell command, test result and question, ending with `run_finished`.
- `on_question=` takes a callback that answers the skill's questions and approvals in code; a push, pull-request or issue command runs only when it answers `yes`. Without one, an interactive run returns `WAITING` and `agent.resume(answer)` continues it.
- `build_graph(...)` returns the compiled LangGraph graph, to add as a node of your own graph:

```python
from langgraph.graph import END, START, MessagesState, StateGraph
from secrulegen import build_graph

rule_agent = build_graph(
    "ollama:<tag>", checkout="/abs/mmt-security", work_dir="/abs/work/run1", mode="unattended"
)

parent = StateGraph(MessagesState)
parent.add_node("rule_agent", rule_agent)
parent.add_edge(START, "rule_agent")
parent.add_edge("rule_agent", END)
app = parent.compile()
```

Details, with an offline example that runs with no model: [docs/api.md](docs/api.md#quick-start).

### Container image and safety

MMT builds on Linux only, so the usual way to run the command line or the API is the container image, which holds MMT-DPI, a built mmt-security checkout, cyberlab and the six skills:

```bash
docker build -t secrulegen:dev .
mkdir -p work
docker run --rm --add-host=host.docker.internal:host-gateway \
  -v "$PWD/work:/work" -e OLLAMA_HOST=http://host.docker.internal:11434 \
  secrulegen:dev run mmt-rule-generator CVE-2021-44228 --unattended --json \
  --model ollama:<tag> --work /work/run1
```

**The container is the sandbox.** The agent runs shell commands with no isolation of its own, as the user that runs `secrulegen`. Run it in the container, one run per container, and never on a shared host. The agent cannot write under `skills/` with its file tools, and in the image the skills belong to another user. The image holds no push credentials.

**Without Docker inside the container** (the default: no socket is mounted) cyberlab labs and the Snort and Suricata engine containers cannot start. The mmt skills then test on external or crafted traces and end at most PARTIAL (for `mmt-rule-generator` the runner enforces this: a reported COMPLETE gets `checked_status: PARTIAL`, see [docs/api.md](docs/api.md)); the Snort and Suricata skills do not work. Mounting the host's Docker socket lifts that limit and gives the container root on the host; [docs/api.md](docs/api.md#container-image) has the exact command, and `scripts/live_run.sh --docker-socket` sets it up. One Anthropic run with the socket mounted reached COMPLETE on Docker Desktop (macOS); see [docs/live-runs.md](docs/live-runs.md).

`secrulegen eval --model A --model B` runs the skills' `evals/evals.json` and writes a results table with one column per model. Runs made with real models are recorded in [docs/live-runs.md](docs/live-runs.md).

## The skills

- **`/mmt-rule-generator`** turns an attack description, CVE or MITRE ATT&CK id into a tested mmt-security XML rule. It researches the attack, checks that MMT-DPI exposes the needed protocol fields, writes the rule, compiles it with `-Werror`, tests it on attack and benign pcaps (from the repo, public sources, or a Docker lab set up through cyberlab), registers it in mmt-security's `check/` suite and opens a PR. When MMT-DPI lacks a field it writes a request for the MMT-DPI maintainers instead.
- **`/snort-rule-generator`** writes Snort 3 rules. Snort 3.7.3.0 runs only in a pinned, hardened Docker container. Every rule is linted (`snort -T`, exact rule count) and replayed on cyberlab attack and benign traces whose provenance (sha256) and cyberlab verify result are checked. It is then registered in the rules repo's `tests/` suite with an evidence dir (`summary.txt`, alerts, logs). `scripts/selftest.sh` proves the harness fails each bad case.
- **`/suricata-rule-generator`** writes Suricata 7 rules. Suricata 7.0.17 runs only in a hardened Docker container from `jasonish/suricata:7.0.17`, pinned by digest. Every rule is linted (`suricata -T`, every rule loaded, no flowbits mismatch), replayed on checked cyberlab traces and registered in the rules repo's `tests/` suite with an evidence dir. `scripts/selftest.sh` proves the harness fails each bad case.
- **`/suricata-to-mmt-rule`** converts a Suricata rule into an mmt-security XML rule. `suricata_parse.py` grades every keyword MAPPED, APPROX or GAP and drafts the XML. `verify_conversion.sh` checks the cyberlab provenance (sidecar sha256 and a passing `verify.json` entry), then replays the attack and benign traces through the converted rule in mmt-security and the original rule in a pinned, hardened Suricata 7.0.17 container. It passes only when both engines alert on the attack and stay silent on the benign trace.
- **`/snort-to-mmt-rule`** converts a Snort 3 rule (Snort 2 through `snort2lua`) into an mmt-security XML rule. `snort_parse.py` grades every keyword and drafts the XML. `verify_conversion.sh` checks the same provenance, then replays the traces through the converted rule in mmt-security and the original in Snort 3.7.3.0 (through `snort-rule-generator`'s `snort.sh`). It passes only when both alert on the attack, MMT at least as often as Snort, and both stay silent on the benign trace.
- **`/mmt-rule-review`** audits an existing mmt-security rule against a complaint — one sentence or a JSON feedback report. It treats the report as untrusted input (its XML is compared, never compiled; the original is fetched from the declared origin only), reproduces a false positive or a false negative on lab traces, fixes the rule, and proves the fix with two measurements: `recall_guard.sh` replays every evidence trace through original and fixed rules, `regression_diff.py` proves no other rule changed on the test bed's `check/` suite. The status is the worst of both verdicts — COMPLETE, PARTIAL, or WONT_FIX when no fix could be proven — and `check_bundle.sh` scans the published bundle for leak shapes and verdict consistency.

**Every rule explains itself.** Each skill writes down how the attack works and which network signal the rule uses (protocol, direction, field or bytes, and why normal traffic does not look like that) before it writes the rule. The explanation also covers the rule logic, benign look-alikes, known evasions and sources: one on the attack, and one on detecting it when such a source exists. It ends with the attack's threat-intelligence references: the MITRE ATT&CK technique ids and the CVE ids, each confirmed by a page fetched in the run or supplied by the input, or `none found — searched: …` when there is none (never an id from memory), and optionally the CAPEC attack-pattern ids, found with `fetch_intel.py <T-id|CVE-id> --capec` and kept only when the pattern's page matches the attack. The report carries the full explanation, and the rule file carries an `Attack:` / `Signal:` / `Sources:` / `References:` header comment, for example `References: ATT&CK T1046; CVE none found` or `References: ATT&CK T1110.001; CAPEC CAPEC-49; CVE none found`. `check_attack_signal.py` (in every skill's `scripts/`) must pass before a run can be COMPLETE; see `skills/<name>/references/attack-signal.md`. Every rule in `examples/` carries it.

## Layout

| Path | Contents |
|---|---|
| `skills/<name>/SKILL.md` | The skill's entry point, read by the agent |
| `skills/<name>/docs/README.md` | Human docs for the skill |
| `skills/<name>/scripts/` | The skill's scripts (test harness, Docker entry point, parsers, `selftest.sh`) |
| `skills/<name>/references/` | Reference material the skill loads on demand |
| `skills/<name>/evals/evals.json` | Eval prompts with assertions |
| `skills/<name>/assets/` | Templates and pinned Dockerfiles |
| `src/secrulegen/`, `tests/` | The headless runner (Python API and CLI) and its tests; reference in [`docs/api.md`](docs/api.md) |
| `Dockerfile`, `scripts/` | The container image, `check_image.sh` (image checks) and `live_run.sh` (a run with a real model, with its evidence) |
| `docs/` | User guide, architecture, development, deployment, the `secrulegen` reference and live-run records |
| `landing-page/` | The project site (Vite + React) with the rule catalog built from `examples/`, live at https://montimage-projects.github.io/security-rule-generator/ |
| `presentation/` | The SecRuleGen overview deck and the script that builds it |
| `bench/`, `verification/` | Benchmark harness and z3 invariant models |
| `examples/` | One dated folder per real run of a skill: brief, research, report, generated rule, evidence, lab traces. See [`examples/README.md`](examples/README.md). |

The eval workspaces (per-iteration run transcripts, grading, benchmarks and evidence for `mmt-rule-generator`, and the skill-standard reports for the other four) are no longer in the tree. They are in the history up to commit [`043f1cb`](https://github.com/montimage-projects/security-rule-generator/tree/043f1cb), under `<skill>-workspace/`.

## Documentation

| Document | For |
|---|---|
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | Picking a skill, running it, reading the result, troubleshooting |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | How the skills, scripts, `secrulegen`, the image and the site fit together |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Setup, tests, working on a skill, code style |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | The container image, running with a model, the site, releases |
| [docs/api.md](docs/api.md) | `secrulegen` Python API and CLI reference |
| [Getting started](https://montimage-projects.github.io/security-rule-generator/docs.html) (site) | The three ways to run the skills, side by side, with install and first-run steps for each |
| [docs/live-runs.md](docs/live-runs.md) | Runs made with real models |
| [CHANGELOG.md](CHANGELOG.md) | Project release history |
| [presentation/README.md](presentation/README.md) | The SecRuleGen overview deck (`.pptx`), its versions and how to rebuild it |

## How mmt-rule-generator was tested

The raw runs (transcripts, outputs, `grading.json`, `benchmark.md`, `review.html`) are in `mmt-rule-generator-workspace/` at commit [`043f1cb`](https://github.com/montimage-projects/security-rule-generator/tree/043f1cb/mmt-rule-generator-workspace).

Each eval ran a fresh, unattended Pi agent with the skill in a sandbox copy of mmt-security. For evals A–D the original repo rule was removed from the sandbox, and the generated rule's alerts were compared with the original's on all 36 `check/` pcaps.

| Iteration | Evals | Graded checks passed | Mean run time |
|---|---|---|---|
| 1 (v1.0) | A data-in-SYN, B Log4Shell, C SSH brute force, D ARP spoofing, E DPI gap (SSH-1), F Suricata (should not trigger) | 48/63 (80%) | 734 s |
| 2 (v1.1) | A–E | 51/59 (84%) | 321 s |
| 3 (v1.3) | A, B, E | 29/32 (90%) | 197 s |
| 4 (v1.3.1) | G HTTP/2 Rapid Reset, H FTP brute force (Docker labs) | 25/36 (69%) | 845 s |
| 5 (v1.4) | G, H | 33/36 (92%) | 342 s |

Generated vs original rules (alerts on the same pcaps): data-in-SYN identical on 4 pcaps; Log4Shell 1 = 1; ARP spoofing 4 = 4; SSH brute force 3 vs 4 (threshold 4 vs 3 attempts).

## Main findings

**About mmt-security / MMT-DPI**
- An unparenthesised mixed boolean expression (`a == 2 || b == 18 && c > 0`) compiles silently into wrong C; `compile_rule` exits 0 even when gcc fails. `test_rule.sh` now catches both.
- `make check` / `make _prepare` can delete `compile_rule` (relink needs `-l:libmmt_core.so`); the `check/` harness compares *all* alerts of *all* rules; `19.SQLI` already fails on a clean tree.
- Rule 77 (Log4Shell) misses the canonical `${jndi:ldap://…}` form (`mmt-rule-generator-workspace/evidence/log4shell_variants.pcap` at `043f1cb`: 0 alerts).
- MMT-DPI v1.10.1's `http2` dissector reports only the **first frame per TCP segment** and parses the connection preface as a frame: on a real nginx capture tshark sees 100 RST_STREAM, MMT 0. Crafted one-frame-per-segment pcaps hide this.

**About the skill (fixed during testing)**
- A test run filed a real GitHub issue in unattended mode → PR/issue actions now require `PR: yes` / `Issue: yes` from the user, checked with `grep`.
- A run escaped its sandbox via `find /` → the repo is pinned to the cwd's git top-level.
- Crafted pcaps compress timing (vsftpd waits ~1 s per failed login) → window/rate rules must be tested on real captures; every pcap is reported with its provenance.
- Docker labs failed on TLS, runtime `pip` on internal networks, and empty captures (`up --abort-on-container-exit`, immediate tcpdump stop) → `run_lab.sh` and validated lab examples.

## Not yet verified

These gaps are also the roadmap: the next work is eval runs for the skills below, the real pull-request path and baseline runs.

- **suricata-rule-generator:** `selftest.sh` (39 cases) and one end-to-end rule (`examples/2026-11-18-suricata-ftp-bruteforce/`, `RESULT PASS`) on a real cyberlab FTP lab, run by the agent that wrote the skill; the 8 prompts in `skills/suricata-rule-generator/evals/evals.json` have not had with-skill or baseline eval runs.
- **suricata-to-mmt-rule:** one ET Open rule (sid 2010954) was converted end to end (`examples/2026-11-18-suricata-to-mmt-et-crimscanner-ua/`, `RESULT PASS`) by the agent that wrote the skill; the 8 prompts in `skills/suricata-to-mmt-rule/evals/evals.json` have not had with-skill or baseline eval runs, and `pcre`, relative modifiers, thresholds and flowbits were not exercised end to end.
- **snort-to-mmt-rule:** one Snort community rule (sid 1:42886) was converted end to end (`examples/2026-11-18-snort-to-mmt-httpbrowser-ua/`, `RESULT PASS`) by the agent that wrote the skill; the whole community ruleset parses and 60 seeded drafts compile, but the 8 prompts in `skills/snort-to-mmt-rule/evals/evals.json` have not had with-skill or baseline eval runs.
- **snort-rule-generator:** `selftest.sh` and `test_rule.sh` pass on a real cyberlab FTP brute-force lab (ProFTPD), but the 7 prompts in `skills/snort-rule-generator/evals/evals.json` have not had with-skill or baseline eval runs.
- **mmt-rule-review:** ten rules were reviewed end to end: four upstream rules with the final harness (`examples/2026-11-24-review-*/`, all `RESULT CLEAN`), and four fork rules (229, 40, 25, 214) and two generated rules (309, 313) in `examples/2026-11-25-review-*/`, all PARTIAL; and `selftest.sh` covers the scripts against a stub engine, but the 8 prompts in `skills/mmt-rule-review/evals/evals.json` have not had with-skill or baseline eval runs.

- The existing-rule and external-trace comparison (mmt-rule-generator 1.7.0, snort- and suricata-rule-generator 1.1.0: search in Step 2, re-check and comparison runs in Step 6, *Results per trace* and *Comparison with existing rules* in the report) has not had an end-to-end or eval run.
- The attack-and-signal explanation (mmt-rule-generator 1.9.0, snort- and suricata-rule-generator 1.2.0, snort-to-mmt-rule and suricata-to-mmt-rule 1.1.0, mmt-rule-review 1.1.0: `attack-signal.md` written at design time, a short version in the rule file, `check_attack_signal.py` gating COMPLETE) is covered by the selftests and by the backfilled examples; it has not had an end-to-end or eval run.
- The ATT&CK and CVE references (mmt-rule-generator 1.10.0, snort- and suricata-rule-generator 1.3.0, snort-to-mmt-rule, suricata-to-mmt-rule and mmt-rule-review 1.2.0: a lookup required in the research step for every input, a seventh part **References.** in `attack-signal.md`, a `References:` line in the rule file, checked by `check_attack_signal.py`) are covered by the selftests and by the backfilled examples, whose ids come only from each bundle's files and `landing-page/data/attack-references.json`; they have not had an end-to-end or eval run.
- The CAPEC references (mmt-rule-generator 1.12.0, snort- and suricata-rule-generator 1.4.0, snort-to-mmt-rule, suricata-to-mmt-rule and mmt-rule-review 1.3.0: an optional CAPEC part of the `References:` line and **References.**, one `fetch_intel.py` in every skill with `--capec` for a technique or a CVE through its CWE ids, `reference:url,capec.mitre.org/…` options in Snort and Suricata rules) are covered by the pytest suite and the selftests on offline fixtures; no example carries a CAPEC part yet, and they have not had an end-to-end or eval run.
- The v1.5.0 fixes (id reserved in Step 1, WORKAROUND caps status at PARTIAL, stray-file check) have not had a fresh eval run.
- The real PR path (push + `gh pr create`) — all evals ran without a git remote.
- No baseline (without-skill) runs; ground truth was the original rules and independent captures.
- Human review of the outputs (`review.html` feedback) has not been recorded.

## Contributing

Bug reports, feature or skill requests, complaints about a rule and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md), and use the [issue templates](https://github.com/montimage-projects/security-rule-generator/issues/new/choose). Report vulnerabilities by email to luong.nguyen@montimage.eu, not in a public issue; see [SECURITY.md](SECURITY.md).

## Related Publications

<!-- Publications, talks and citations: filled in by the publications step. -->

## Owner and contact

SecRuleGen is owned by [Montimage](https://www.montimage.eu). Contact: luong.nguyen@montimage.eu.

## Licence

The repository, including `secrulegen`, is licensed under the Apache License 2.0; see [LICENSE](LICENSE). Each of the six skills also carries its own Apache-2.0 copy (`skills/mmt-rule-generator/LICENSE`, `skills/snort-rule-generator/LICENSE`, `skills/suricata-rule-generator/LICENSE`, `skills/suricata-to-mmt-rule/LICENSE`, `skills/snort-to-mmt-rule/LICENSE`, `skills/mmt-rule-review/LICENSE`), so a skill installed on its own keeps its licence.

Third-party rules used as test data keep their own licence:

- `examples/2026-11-18-suricata-to-mmt-et-crimscanner-ua/rules/` holds an Emerging Threats Open rule (BSD) and its mmt-security conversion, with the notice in `rules/NOTICE.md` and the licence text in `rules/LICENSE-ET-Open-BSD.txt`.
- `examples/2026-11-18-snort-to-mmt-httpbrowser-ua/rules/` holds a Snort 3 Community Ruleset rule (GPL v2), its mmt-security conversion and the sensitivity mutants derived from it, all GPL v2, with the notice in `rules/NOTICE.md` and the licence text in `rules/LICENSE-GPL-2.0.txt`.

## Acknowledgments

- [mmt-security](https://github.com/montimage/mmt-security) and MMT-DPI by Montimage, [Snort 3](https://www.snort.org) and [Suricata](https://suricata.io), the engines the rules target.
- [LangGraph](https://github.com/langchain-ai/langgraph) and [LangChain Deep Agents](https://docs.langchain.com/oss/python/deepagents/skills), which `secrulegen` is built on.
- [cyberlab](https://github.com/montimage-projects/cyberlab), which provides the lab traffic.
- The Emerging Threats Open and Snort Community rulesets, used as conversion test data.
