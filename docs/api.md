# secrulegen: Python API and CLI

`secrulegen` runs the skills in [`skills/`](../skills/) without an interactive coding agent. It is a LangGraph application built with [LangChain Deep Agents](https://docs.langchain.com/oss/python/deepagents/skills): the agent reads the `SKILL.md` folders as they are, runs their scripts through a shell, and writes the same `report.md` a coding agent would. The CLI is a thin layer over the Python API described here.

- [Install](#install)
- [Quick start](#quick-start)
- [Offline example](#offline-example)
- [RuleAgent](#ruleagent)
- [Result, statuses and exit codes](#result-statuses-and-exit-codes)
- [Events](#events)
- [Run modes, questions and approvals](#run-modes-questions-and-approvals)
- [Model configuration](#model-configuration)
- [Skills](#skills)
- [Use the graph in another LangGraph application](#use-the-graph-in-another-langgraph-application)
- [Safety](#safety)
- [Container image](#container-image)
- [Evaluation across models](#evaluation-across-models)
- [CLI reference](#cli-reference)
- [Environment variables](#environment-variables)
- [Stability](#stability)

## Install

Python 3.11 or later.

```bash
uv tool install .        # or: pipx install .
secrulegen list
```

The wheel carries a copy of `skills/`, so an installed tool lists the six skills with no checkout. For development, `uv sync` installs the package in `.venv` from `uv.lock`; `pytest -q` runs the tests with a scripted model and no network.

MMT builds on Linux only. On macOS and Windows, run the skills in the [container image](#container-image).

## Quick start

```python
from secrulegen import RuleAgent

agent = RuleAgent(
    model="anthropic:<model-id>",        # or "ollama:<tag>", or a LangChain chat model object
    checkout="~/mmt-security",
    work_dir="./work/run1",
    mode="unattended",
)
result = agent.run("mmt-rule-generator", "CVE-2021-44228")
print(result.status, result.rules, result.report_path)

for skill in agent.list_skills():
    print(skill.name, skill.version, skill.description)
```

The same run from the command line:

```bash
secrulegen run mmt-rule-generator CVE-2021-44228 --unattended --json \
  --model anthropic:<model-id> --checkout ~/mmt-security --work ./work/run1
```

Replace `<model-id>` with a model from [Anthropic's model list](https://docs.anthropic.com/en/docs/about-claude/models). No model is built in.

## Offline example

This example runs as written, with no model provider and no MMT install: a scripted model from `secrulegen.testing` replays fixed turns. The test suite runs it on every change.

<!-- example: offline -->
```python
import tempfile
from pathlib import Path

from secrulegen import RuleAgent
from secrulegen.testing import say, scripted_model, tool_call

root = Path(tempfile.mkdtemp())
checkout = root / "mmt-security"
checkout.mkdir()
work = root / "work"

# The scripted model stands in for the LLM: one entry per model turn.
model = scripted_model(
    [
        tool_call("ask_user", question="Approve the design?", recommended_answer="yes"),
        tool_call("execute", command="mkdir -p rules && echo '<beginning/>' > rules/230.demo.xml"),
        tool_call(
            "write_file",
            file_path=str(work / "report.md"),
            content="# Rule 230 — Demo attack: COMPLETE\n\n- Rule: `rules/230.demo.xml`\n",
        ),
        say("Done."),
    ]
)

with RuleAgent(model, checkout=checkout, work_dir=work, mode="unattended") as agent:
    print([skill.name for skill in agent.list_skills()])
    for event in agent.stream("mmt-rule-generator", "CVE-2021-44228"):
        print(event.type, event.data.get("command", ""))
    result = agent.result

print(result.status, result.exit_code, [Path(rule).name for rule in result.rules])
print((work / "questions.md").read_text())
```

It prints the six skill names, then `run_started`, `question`, `command`, one inferred `step` event for each of the ten `mmt-rule-generator` steps (the scripted demo has no direct step evidence), `run_finished`, then `COMPLETE 0 ['230.demo.xml']` and the question the unattended run logged with the answer it used.

## RuleAgent

```python
RuleAgent(
    model=None, *, checkout=None, work_dir=None, mode=None, skills_dir=None,
    extra_skills=(), tools=(), on_question=None, thread_id=None,
    base_url=None, api_key_file=None, num_ctx=None, context_window=None,
    max_tokens=None, request_timeout=None,
    shell_env=(), shell_timeout=1800, check_model=None,
)
```

| Argument | Meaning | Default |
|---|---|---|
| `model` | `provider:model` string, or a LangChain chat model object | `$SECRULEGEN_MODEL` |
| `checkout` | the mmt-security checkout; every shell command runs there | `$SECRULEGEN_CHECKOUT`, then the current directory |
| `work_dir` | the run's work dir, exported to the agent shell as `$WORK`; questions, state and checkpoints are restricted to the owner where POSIX permissions apply | `$SECRULEGEN_WORK`, then a new directory under `~/.cache/secrulegen/` |
| `mode` | `"unattended"` or `"interactive"` | `"interactive"` when `on_question` is given, else `"unattended"` |
| `skills_dir` | the skills directory | see [Skills](#skills) |
| `extra_skills` | more skill folders, or directories of skill folders | none |
| `tools` | extra LangChain tools for the agent | none |
| `on_question` | callback `(Question) -> str` that answers questions and approvals | none |
| `thread_id` | LangGraph thread id of the run | a new id |
| `base_url`, `api_key_file`, `num_ctx`, `context_window`, `max_tokens`, `request_timeout` | model options | see [Model configuration](#model-configuration) |
| `shell_env` | names of extra environment variables for the agent shell | none |
| `shell_timeout` | seconds one shell command may run | 1800 |
| `check_model` | send one tool-call turn to the model before the first run | on for a model string, off for a model object |

The model is resolved at the first run, so `list_skills()` and `doctor()` work without one.

| Method | Returns |
|---|---|
| `run(skill, input)` | `RunResult` |
| `arun(skill, input)` | the same, awaitable; the run executes in a worker thread |
| `stream(skill, input)` | an iterator of `StepEvent`; the last one is `run_finished` |
| `resume(answer)` / `stream_resume(answer)` | continues a `WAITING` run with the answer |
| `result` | the `RunResult` of the last run |
| `list_skills()` | `list[SkillInfo]`: `name`, `version`, `description`, `path` |
| `doctor()` | `list[DoctorCheck]`: `name`, `ok`, `level`, `detail`, `hint` |
| `preflight()` | nothing; raises `ModelPreflightError` when the model does not answer a tool call |
| `build_graph()` | the compiled LangGraph graph of this agent |
| `close()` | closes the checkpoint database; `RuleAgent` is also a context manager |

Wrong options raise `UsageError`; its `hint` attribute says what to change. Both it and `ModelPreflightError` derive from `SecrulegenError`.

Use one work dir per run. The runner creates it, exports it as `$WORK` and `$XDG_CACHE_HOME`, and keeps two files of its own there: `secrulegen-checkpoints.sqlite` (LangGraph checkpoints) and `secrulegen-run.json` (the thread to resume).

## Result, statuses and exit codes

`run()` returns a frozen dataclass. `result.to_dict()` is exactly what `secrulegen run --json` prints.

| Field | Content |
|---|---|
| `status` | see the table below |
| `skill`, `input`, `mode`, `model` | what was run; `model` is the model string or the class name of a model object |
| `report_path` | the run's `report.md`, or `None` |
| `rule_id`, `title` | from the status line of the report (its first `#` heading) |
| `rules` | absolute paths of the rule files the run produced, when they exist: the `rules/*.xml` the report's `## Artifacts` section names (a rule cited elsewhere, such as an existing rule under `## Comparison with existing rules`, is not one), plus any `rules/*.xml` beside the report. A report with no such section names its rules by file name: those starting with `<rule_id>.`, or all of them when there is no rule id |
| `evidence` | absolute paths of the test files the report names and of the saved outputs (`regression-*.txt`, `compare/*.txt`, `recall-guard.txt`, `candidates.txt`) |
| `questions_path` | `$WORK/questions.md` when the run logged a question |
| `work_dir`, `thread_id` | where the run worked and the thread to resume |
| `reason` | why, for `NO_REPORT`, `ERROR` and `WAITING` |
| `question` | the pending question of a `WAITING` run: `kind`, `question`, `recommended_answer`, `command` |
| `checked_status` | for a reported `COMPLETE` of `mmt-rule-generator`: `COMPLETE` when every check in `checks` that ran passed, `PARTIAL` when one failed; `None` otherwise (no check ran). `status` and `exit_code` keep what the model reported |
| `checks` | the runner's own checks of a reported `COMPLETE`, each `{name, passed, detail}` (`passed` is `None` when skipped); `[]` when none ran. See *Checked status* below |
| `exit_code` | the process exit code for this status |

The status comes from the status line of `report.md`, its first `#` heading, which the skills define: `# Rule <id> — <name>: <STATUS>` for the mmt-security skills, `# Snort rule <sid> — <name>: <STATUS>` and `# Suricata rule <sid> — <name>: <STATUS>` for the other two. Text after the status (`: PARTIAL — `rules/232.x.xml``) is allowed. Lines before that heading (a preamble some models write) are skipped, and a status word outside the heading is never used. A heading of another shape still gives the status when it carries exactly one status word; `title` is then `None`. The runner adds three statuses of its own.

| Status | Exit code | Meaning |
|---|---|---|
| `COMPLETE` | 0 | the skill's own status |
| `PARTIAL` | 1 | the skill's own status |
| `BLOCKED` | 2 | the skill's own status |
| `WONT_FIX` | 3 | the skill's own status (`mmt-rule-review`) |
| `NO_REPORT` | 4 | the run ended with no `report.md`, or its first `#` heading carries no status |
| `ERROR` | 5 | the run raised an exception; `reason` holds the message |
| `WAITING` | 6 | an interactive run stopped at a question; continue it with `resume()` |
| (usage error) | 64 | a wrong option, path, skill name or model; the CLI prints the error and a hint on stderr |

**Checked status.** The status is the model's claim. For `mmt-rule-generator`, a reported `COMPLETE` is then checked by the runner against the skill's status rules (`skills/mmt-rule-generator/references/final-report.md`), in this order:

| Check | Passes when |
|---|---|
| `compile` | every rule in `rules` compiles with `-Werror` through the checkout's `compile_rule` (a `.so` is built and the log has no warning or error); fails when the report lists no rule |
| `attack_signal` | `check_attack_signal.py --report` gives RESULT PASS on the report and the rules. Fails on a report with none of the explanation's bold parts (`**Attack.**` … `**References.**`). `verify.check_complete(..., legacy_reports=True)` skips it instead (`passed: None`) on such a report, for the reports recorded before the skill required them; the runner never passes it. Exit 1 of the script (a usage error) is named as such |
| `checks_table` | the report's `## Checks` table exists and no row's Status column says `UNTESTED` or `FAIL` |
| `docker` | a Docker daemon is reachable (`docker info`, as `doctor` checks it). Without one cyberlab labs cannot run, so the run is at most PARTIAL |

A failed check is named in `checks` with its detail, and `checked_status` is then `PARTIAL`. A check that raises is a failed check; it never turns the run into `ERROR`. The Checks table's *Existing-rule search* and *External traces* rows are informational and not read. The CLI prints it on a `checked:` line. The runner does not compare variants listed in `research.md` (free text) or a "duplicate of an existing rule" verdict; those stay with the reader of the report.

The report is looked up in the work dir, then in a directory the run created under it, then under the checkout's `examples/` (where `mmt-rule-review` writes its bundle). A report older than the run is ignored.

## Events

`stream()` yields `StepEvent(type, step, name, data)`:

| `type` | When | `data` |
|---|---|---|
| `run_started` | first | `input`, `mode`, `work_dir`, `thread_id`, `model_limits` (`max_tokens`, `request_timeout` in force; `None` where the model sets none) |
| `skill_loaded` | the model read the skill's `SKILL.md` | `path` |
| `step` | a skill step; `step` is its number and `name` its name | `source`, and `result` or `file` |
| `command` | a shell command was issued | `command` |
| `test_result` | a `PASS …`, `FAIL …` or `RESULT …` line in a command's output | `status`, `check` |
| `question` | the run asked a question | `question`, `recommended_answer` |
| `nudge` | a model turn had no text and no tool call, or was cut at the output-token limit, and the run asked the model to continue | `reason` (`empty_turn` or `max_tokens`), `message`, `count`, `limit` |
| `model_limit` | a model reply was cut at the output-token limit (in the main agent or a subagent), or a model call timed out after the client's retries | `reason` (`max_tokens` or `timeout`), and `max_tokens` and `finish_reason` (the provider's stop reason), or `request_timeout` |
| `run_finished` | last | the result, as `to_dict()` |

Step events come from three sources:

- `source: "report"`: the model printed a Step Completion Report block (`◆ Step N — <name>` … `Result: PASS | FAIL | PARTIAL`). `mmt-rule-generator`, `snort-rule-generator`, `suricata-rule-generator`, `snort-to-mmt-rule` and `suricata-to-mmt-rule` define these blocks.
- `source: "tool"`: the model read a reference file or ran a script that a step of `SKILL.md` names. `mmt-rule-review` prints no step blocks, so most of its directly evidenced steps are reported this way.
- `source: "inferred"`: the run reached a final report but a step had no direct evidence. This covers fileless steps such as `mmt-rule-review` Steps 0, 2, 5 and 8, and any other ordered-workflow gap. The event's `result` is `None` and its `reason` says why it was emitted; it is an observability event, not a claim that the step passed.

A completed run therefore yields at least one `step` event for every step of the loaded skill. A run that ends `WAITING`, `NO_REPORT` or `ERROR` does not infer steps after the point where it stopped.

## Run modes, questions and approvals

The skills ask questions: the intake in Step 1, the design approval in Step 3, and an explicit confirmation before any pull request or issue. The agent has one tool for all of them, `ask_user(question, recommended_answer)`.

| Mode | A question | A push, pull-request or issue command |
|---|---|---|
| `unattended` | appended to `$WORK/questions.md` with the recommended answer, which is used | never executed |
| `interactive` with `on_question` | the callback's return value is the answer | the callback is asked; it runs only on `yes` |
| `interactive` without `on_question` | a LangGraph interrupt: the run returns `WAITING` | the same; it runs only after `resume("yes")` |

```python
from secrulegen import Question, RuleAgent

def on_question(question: Question) -> str:
    if question.kind == "approval":          # question.command is the shell command
        return "no"
    return question.recommended_answer or "yes"

agent = RuleAgent(model="ollama:<tag>", checkout="~/mmt-security", on_question=on_question)
```

Without a callback, answer and continue, from the same process or a later one:

```python
agent = RuleAgent(model="ollama:<tag>", checkout="~/mmt-security", work_dir="./work/run1", mode="interactive")
result = agent.run("mmt-rule-generator", "CVE-2021-44228")
while result.status == "WAITING":
    print(result.question["question"])
    result = agent.resume(input("> "))
```

A `WAITING` result carries one question. When one model turn asks several (two `ask_user` calls, or a question and a push), each `resume()` answers the question shown and the run returns `WAITING` again with the next one, until none is left. An approval is never answered by the answer to another question.

A later process resumes with a new `RuleAgent` on the same `work_dir`: the thread id and the checkpoints are stored there. On the command line, `secrulegen run … --interactive` asks on the terminal, and `secrulegen resume --work DIR --model PROVIDER:MODEL --answer TEXT` continues a run that was left waiting; the `WAITING` output prints that command with the model of the run.

A model that ends its turn on a plain-text question instead of calling `ask_user` is handled the same way, up to five times per run.

A model turn with no text and no tool call does not end the run while there is no `report.md`: in both modes, the run sends the model a short message asking it to continue and yields a `nudge` event. This happens at most three times per run, counted across `resume()`. When the model ends a fourth turn empty with still no report, the result is `NO_REPORT` with the reason `the model ended 4 turns with no text and no tool call and wrote no report`. An empty turn after the report is written ends the run normally. A turn that ends on text that is not a question still ends the run.

A model turn cut at the output-token limit (`max_tokens`, see [Model configuration](#model-configuration)) is not where the model meant to stop, so it does not end the run either while there is no `report.md`: the run yields a `model_limit` event, then asks the model to continue from where it stopped with shorter reasoning, and yields a `nudge` event with the reason `max_tokens`. This happens at most three times per run, counted across `resume()` and apart from the empty turns. A fourth cut turn with still no report ends the run `NO_REPORT` with the reason `the model reached the output token limit (max_tokens) in 4 turns and wrote no report`.

The push gate matches `git push` and the writing forms of `gh pr`, `gh issue`, `gh release`, `gh repo`, `gh gist`, `gh workflow`, `gh label`, `gh secret` and `gh api`, including `git -C dir push`, `git subtree push`, `env X=1 git push`, `sh -c 'git push'` and a command continued over a backslash-newline. It runs in the shell backend, below the agent and its subagents. It reads shell text, so it is best effort: an alias, a script file or an encoded command gets past it. For that reason the container image holds no push credentials and `gh` is not logged in.

## Model configuration

The model is a `provider:model` string resolved with LangChain's `init_chat_model`, or a chat model object you build yourself. `secrulegen preflight --model …` sends one turn and requires a tool call back; `run` does the same before it starts.

**Anthropic**

```bash
secrulegen run mmt-rule-generator CVE-2021-44228 --model anthropic:<model-id> --api-key-file /run/secrets/anthropic.key
```

Without `--api-key-file`, `langchain-anthropic` reads `ANTHROPIC_API_KEY` from the environment.

**Ollama**

```bash
export OLLAMA_HOST=http://localhost:11434
secrulegen run mmt-rule-generator CVE-2021-44228 --model ollama:<tag> --num-ctx 32768
```

`--base-url` or `$OLLAMA_HOST` gives the server. `--num-ctx` sets the context window (default 32768, which is also the practical minimum: the skill text, the references and the tool output of one step do not fit in less). The same number is given to deepagents, which starts summarising the conversation at 85 % of it.

**vLLM or another OpenAI-compatible server**

```bash
secrulegen run mmt-rule-generator CVE-2021-44228 --model openai:<served-model-name> \
  --base-url http://vllm:8000/v1 --context-window 32768
```

With `--base-url`, an `openai:` model uses the Chat Completions API (these servers do not serve the Responses API) and a placeholder key unless `--api-key-file` gives one. Set `--context-window` to the model's window; without it, deepagents assumes a large one and summarises too late.

**Output-token limit and request timeout.** A model turn that does not stop can otherwise run until the server's context is full or a proxy cuts the connection: one call of a recorded vLLM run generated for 30 minutes. `max_tokens=` / `--max-tokens TOKENS` / `$SECRULEGEN_MAX_TOKENS` limits the output tokens of one model call, and `request_timeout=` / `--request-timeout SECONDS` / `$SECRULEGEN_REQUEST_TIMEOUT` the seconds of one call. Both must be positive integers.

| Model | `max_tokens` goes to | Default | `request_timeout` goes to | Default |
|---|---|---|---|---|
| `openai:` with `--base-url` (vLLM, OpenAI-compatible) | `max_tokens` (sent as `max_completion_tokens`) | 32768, or a quarter of `--context-window` when that is smaller | the client's `timeout`, per attempt, with 1 retry | 900 s |
| `ollama:` | `num_predict` | 32768 | the HTTP client's `timeout`: the reply streams, so this is the longest wait for its next chunk (the first one comes after the prompt evaluation) | 1800 s |
| any other (`anthropic:`, `openai:` without `--base-url`, …) | `max_tokens` | the provider's | `timeout` | the provider's |

An OpenAI-compatible call does not stream, so its timeout bounds the whole call: with the defaults, a call that never finishes costs at most 900 s, plus one retry of 900 s and a short backoff, before the run ends `ERROR`. With `--context-window`, `max_tokens` is reserved out of the window given to deepagents (`context_window - max_tokens`), because vLLM rejects a request whose prompt plus `max_tokens` exceeds its `max_model_len`; a `--max-tokens` of at least `--context-window` is a usage error. With thinking on, the reasoning counts against `max_tokens`: keep it large enough for a turn to reason and still answer.

A reply cut at `max_tokens` yields a `model_limit` event, and the run asks the model to continue (see [Run modes](#run-modes-questions-and-approvals)). A call that times out is retried by the provider client; a retry that succeeds is not visible in the events. When the retries are used up, the run yields a `model_limit` event with the reason `timeout` and ends `ERROR` with a reason that starts `each attempt of the model call timed out after <seconds> s (request_timeout)`.

**Keys.** Provider keys are not copied into the agent shell environment and are not written to the result, the events or the logs. `--api-key-file` reads the key from a file, so it does not have to be in the process environment at all. This is not isolation from the agent: the agent's shell runs as the same user as the tool, so it can read a key file that the tool can read, and on Linux it can read the tool's environment through `/proc`. Use a key with the narrowest scope the provider offers, and prefer the file option in the container.

The prompts, the skill text, the attribute catalogue and the tool output of each step go to the configured model. Pcaps are evaluated locally.

## Skills

The skills directory is the first of: `skills_dir=` / `--skills`, `$SECRULEGEN_SKILLS_DIR`, `/skills` (the container image), the source checkout's `skills/`, the copy packaged in the wheel. Every subfolder with a `SKILL.md` is a skill; `name`, `description` and `metadata.version` come from its frontmatter, and the folder name must equal `name`. A new folder is picked up with no code change.

`extra_skills=[…]` (`--extra-skills DIR`, repeatable) adds your own skills. An entry is a skill folder or a directory of skill folders. A single skill folder is loaded through its parent directory, so keep your skills in a directory of their own.

The tool makes no copy of the skill text at run time. The agent reads `SKILL.md` and the references from the skills directory, under its real absolute path, which is also the path the shell uses for the skill's scripts.

## Use the graph in another LangGraph application

`build_graph` returns the compiled graph (`CompiledStateGraph`). Its state is `{"messages": [...]}`.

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

`build_graph(model, *, checkout, work_dir, mode, skills_dir, extra_skills, tools, on_question, checkpointer, shell_env, shell_timeout)` takes the same options as `RuleAgent`. Pass a `checkpointer` to use interrupts when you invoke the graph on its own; as a node, it uses the parent graph's checkpointer. `resolve_model(...)` builds the chat model from the options of [Model configuration](#model-configuration) when you need more than a model string. `RuleAgent` adds what the bare graph does not have: the run prompt that starts a skill by name, the result parser and the events.

## Safety

- **The container is the sandbox.** The agent's `execute` tool is a plain local shell (deepagents `LocalShellBackend`) with no isolation of its own. Whatever the user running `secrulegen` can do, the agent can do. Run it in the container image, one run per container, and not on a shared host.
- **Skills are read-only.** The skills directories are mounted into the agent's filesystem tools read-only: `write_file` and `edit_file` on any path under them are denied, also through a symlink. The skills' *Self-Improve* section therefore does nothing here. The shell is not covered by that rule; in the image the skills are owned by root and the agent runs as another user.
- **No push without approval.** See [Run modes](#run-modes-questions-and-approvals).
- **Shell environment.** The agent shell gets an allow-list of variables (`PATH`, `HOME`, locale, proxy and certificate settings, `MMT_DPI_DIR`, `CYBERLAB_DIR`, `LD_LIBRARY_PATH`, `DOCKER_HOST`, the image variables of the skills) plus `WORK`, `XDG_CACHE_HOME` and `MMT_SEC_REPO`, which the runner sets. `shell_env` / `--env NAME` adds a variable by name. A name that matches `*_API_KEY`, `*_TOKEN`, `*_SECRET`, `GH_*`, `GITHUB_*`, `ANTHROPIC_*`, `OPENAI_*` or `TAVILY_*` is refused.
- **Web access.** The agent has a `fetch_url` tool (HTTP and HTTPS only) for the research step, and a `web_search` tool when `TAVILY_API_KEY` is set.
- **Published bundles.** `mmt-rule-review`'s `check_bundle.sh` leak check is part of the skill and runs as before.

## Container image

The [`Dockerfile`](../Dockerfile) builds everything a run needs from pinned upstream commits: MMT-DPI in `/opt/mmt/dpi`, an mmt-security checkout in `/home/agent/mmt-security` with `compile_rule`, `mmt_sec_standalone` and `rule_info` built, cyberlab in `/opt/cyberlab` (`CYBERLAB_DIR`), the six skills side by side in `/skills`, `python3`, `xmllint`, `tshark`, `valgrind`, the Docker CLI and an unauthenticated `gh`. The agent runs as the non-root user `agent`; `/skills` belongs to root.

```bash
docker build -t secrulegen:dev .
scripts/check_image.sh secrulegen:dev        # list, doctor, read-only skills, cyberlab probe, a -Werror compile
docker run --rm secrulegen:dev list
docker run --rm secrulegen:dev doctor
```

A run, with the work dir kept on the host and Ollama running on the host:

```bash
mkdir -p work
docker run --rm --add-host=host.docker.internal:host-gateway \
  -v "$PWD/work:/work" -e OLLAMA_HOST=http://host.docker.internal:11434 \
  secrulegen:dev run mmt-rule-generator CVE-2021-44228 --unattended --json \
  --model ollama:<tag> --work /work/run1
```

On a Linux host, build with `--build-arg AGENT_UID=$(id -u)` so the `agent` user can write to the mounted work dir. For a provider key, mount the key file read-only and pass `--api-key-file`.

**Without a Docker socket (the default).** The container has the Docker CLI but no daemon. cyberlab labs and the Snort and Suricata containers cannot start, so the skills skip the lab branch: variants with no external trace are tested on a crafted pcap or stay UNTESTED, and the status is at most PARTIAL. `secrulegen doctor` reports this as `DEGRADED` and exits 2. The Snort and Suricata skills need their engine containers and do not work in this mode.

**With the host's Docker socket.** Labs then run as sibling containers on the host. This gives the container, and so the agent, root on the host. Lab containers resolve bind mounts on the host, so every directory they use must sit at the same absolute path inside and outside:

```bash
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock --group-add "$(stat -c %g /var/run/docker.sock)" \
  -v /abs/mmt-security:/abs/mmt-security -v /abs/work:/abs/work -v /abs/cyberlab:/abs/cyberlab \
  -e CYBERLAB_DIR=/abs/cyberlab \
  secrulegen:dev run mmt-rule-generator CVE-2021-44228 --unattended \
  --model ollama:<tag> --checkout /abs/mmt-security --work /abs/work/run1
```

`secrulegen doctor --checkout /abs/mmt-security --work /abs/work/run1` fails when the socket is mounted but not accessible (it prints the `--group-add` fix), and reports a mount whose host and container paths differ. A mounted checkout must have its three engine binaries built in the image (`make compile_rule standalone rule_info`), as the skills' Step 0 explains.

Run one skill per container: the test harness writes fixed files under `/tmp`.

This mode has been exercised by one live run on Docker Desktop (macOS, arm64), which reached COMPLETE with a cyberlab lab; it has not been run on a Linux host. `scripts/live_run.sh --docker-socket` prepares the same-path mounts and the socket group for you.

[`scripts/live_run.sh`](../scripts/live_run.sh) wraps a run in the image and keeps its evidence; [live-runs.md](live-runs.md) records the runs made with real models.

## Evaluation across models

```bash
secrulegen eval --model anthropic:<model-id> --model ollama:<tag> --checkout ~/mmt-security --out eval-results/today
```

`secrulegen eval` (Python: `run_evals`) runs each skill's `evals/evals.json`, by default for `mmt-rule-generator` and `mmt-rule-review`, once per model, unattended, and writes `results.md` (a table with one column per model) and `results.json`. It exits 1 when a case fails.

- **Sandbox.** Each case and model runs in a fresh copy of the checkout: a git worktree at the checkout's current commit when it is a git repository (the three engine binaries are copied in), otherwise a directory copy. The copy is removed afterwards.
- **Ground truth.** When a case names a rule to regenerate (`ground_truth.rule`), that rule is removed from the copy first: its XML, its compiled `.so`, its copies under `test/` and its lines in `check/expect/*.csv`. `results.json` lists what was removed.
- **Skipped cases.** A negative-trigger case ("this prompt must not start the skill") does not apply to a runner that starts the skill by name. A case whose input file is described in prose, or whose prompt holds a `<placeholder>`, is skipped unless `evals/fixtures/<id>/` provides the files.
- **Grading.** A case passes when the run wrote a report whose status is one the case's `expected_output` names; a happy-path case that names none must end `COMPLETE`, any other case that names none must reach a final report. The prose `expectations` of a case are counted in `results.json` and are not graded.

## CLI reference

| Command | Purpose |
|---|---|
| `secrulegen run <skill> <input> [--checkout PATH] [--work DIR] [--model PROVIDER:MODEL] [--unattended \| --interactive] [--json] [--thread-id ID]` | run a skill |
| `secrulegen resume --work DIR --answer TEXT [--json]` | answer a waiting run and continue it |
| `secrulegen list [--json]` | name, version and description of each skill |
| `secrulegen doctor [--checkout PATH] [--work DIR] [--json]` | check the environment |
| `secrulegen preflight --model PROVIDER:MODEL` | check that the model answers a tool call |
| `secrulegen eval --model PROVIDER:MODEL [--model …] [--skill NAME] [--out DIR] [--json]` | run the evals per model |

`run`, `resume`, `preflight` and `eval` also take `--base-url`, `--api-key-file`, `--num-ctx`, `--context-window`, `--max-tokens`, `--request-timeout`, `--env NAME`, `--shell-timeout`, `--skills DIR` and `--extra-skills DIR`. Every command has `--help`.

`run` is interactive on a terminal and unattended with `--json` or without a terminal. Results go to stdout; errors, questions and progress go to stderr.

`doctor` checks the skills, the mmt-security checkout and its engine binaries, MMT-DPI, `python3`, `xmllint`, Docker, cyberlab, and the optional `gh`, `tshark` and `valgrind`. Each missing item comes with a fix hint. Exit code 0: nothing required or degrading is missing; 1: a required dependency is missing; 2: runs work but end at most PARTIAL (no Docker daemon or no cyberlab).

## Environment variables

| Variable | Used for |
|---|---|
| `SECRULEGEN_MODEL` | the model, when `--model` is not given |
| `SECRULEGEN_BASE_URL` | the model endpoint |
| `SECRULEGEN_API_KEY_FILE` | the provider key file |
| `SECRULEGEN_NUM_CTX` | Ollama context window |
| `SECRULEGEN_CONTEXT_WINDOW` | context window of an OpenAI-compatible model |
| `SECRULEGEN_MAX_TOKENS` | output tokens of one model call |
| `SECRULEGEN_REQUEST_TIMEOUT` | seconds of one model call |
| `SECRULEGEN_CHECKOUT` | the mmt-security checkout |
| `SECRULEGEN_WORK` | the work dir |
| `SECRULEGEN_SKILLS_DIR` | the skills directory |
| `OLLAMA_HOST` | the Ollama server, when no base URL is given |
| `TAVILY_API_KEY` | enables the `web_search` tool |
| `MMT_DPI_DIR`, `CYBERLAB_DIR` | read by `doctor` and passed to the skills |

An option given on the command line or as an argument wins over its environment variable.

## Stability

The public API is everything importable from `secrulegen` (`secrulegen.__all__`) plus `secrulegen.testing`, the CLI commands and options, the JSON fields of the result and the exit codes. It follows semantic versioning from the first release: a breaking change to any of them needs a new major version. Modules such as `secrulegen.agent` or `secrulegen.guard` are internal. `deepagents`, `langgraph` and `langchain` are pinned to exact versions in `pyproject.toml` and `uv.lock`.
