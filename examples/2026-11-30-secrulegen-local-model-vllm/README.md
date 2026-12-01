# Local model run: `mmt-rule-generator` on CVE-2021-44228 with vLLM (`openai:montimage-dgx-spark`)

Issue [#58](https://github.com/montimage-projects/security-rule-generator/issues/58), the follow-up to #53: one unattended `secrulegen` run of `mmt-rule-generator` with a local model in the container image, made with `scripts/live_run.sh`. The model is Qwen3.6-35B-A3B (NVFP4) served by vLLM on an NVIDIA DGX Spark, reached through its OpenAI-compatible API ([model.md](model.md) has the weights revision, the server image digest and the serve flags). The run ended `COMPLETE` in 36 minutes, with a report and a rule that compiles with `-Werror`. The rule is stock rule 77 rewritten under a new id.

| | |
|---|---|
| Date | 2026-11-30 |
| Host | NVIDIA DGX Spark (GB10, aarch64, Linux, Docker 29.2.1). Image and model on the same host |
| Image | `secrulegen:issue58` (`sha256:913f739865efb624f9ac7b3af327d9ba90945c70535a258c4194dd2cf73d20a0`), built on the DGX from `main` at `1ae9808`; `scripts/check_image.sh` → `RESULT PASS` |
| Model | `openai:montimage-dgx-spark` = `unsloth/Qwen3.6-35B-A3B-NVFP4` @ `739af1e7aac320af1682ed1e0cce369af4c5265d`, vLLM, thinking on |
| Context window | `--context-window 131072` (the `num_ctx` equivalent for an OpenAI-compatible model; the server's `max_model_len` is 262144) |
| Docker socket | none (cyberlab labs unavailable) |
| Preflight | `secrulegen preflight` → `ok: the model answered a tool call` |

## Command

```bash
docker build -t secrulegen:issue58 .
scripts/live_run.sh --model openai:montimage-dgx-spark --base-url http://host.docker.internal:8001/v1 \
  --context-window 131072 --image secrulegen:issue58 --input CVE-2021-44228 --out live-run-58-vllm-3
```

which runs, in the container:

```text
secrulegen run mmt-rule-generator 'CVE-2021-44228' --unattended --json --model openai:montimage-dgx-spark --work /out/work
```

## Outcome

| Duration | Final status | `report.md` | Rule | Compile with `-Werror` |
|---|---|---|---|---|
| 35 min 34 s (08:49:34 → 09:25:09 UTC, first to last checkpoint), 64 model turns, 71 tool calls; one model call took 30 of those minutes | **COMPLETE** (`live_run.sh` exit 0). The status is the model's own claim; see below | [report.md](report.md) | [rule 230 `log4shell_jndi_injection`](rules/230.log4shell_jndi_injection.xml), a rewrite of stock rule 77 | `live_run.sh`: **PASS** ([compile.txt](compile.txt)). Independent: **PASS** ([replay.txt](replay.txt)) |

Two earlier attempts with the same image and command, on 2026-11-27, ended without a report. They are not kept in this record.

## What the run did

From [trace.md](trace.md) (every model turn and tool call, read from the run's checkpoint) and [timing.tsv](timing.tsv):

1. **Preflight**: a work dir under `/out/work/mmt-rule-generator/`, one `ask_user` call that asked nothing to decide ("let me verify this is the correct checkout", recorded answer `proceed`, [questions.md](work/questions.md)), repo sync, engine binaries, MMT-DPI `1.11.0 (d9775bf)`, regression baseline clean, `cyberlab_deps.sh probe` (local checkout found). The model never ran `cyberlab doctor` and requested no lab.
2. **Intake and research**: [brief.md](work/mmt-rule-generator/20261130-084941/brief.md) with `ASSUMED` answers and no design question; `fetch_intel.py` for CVE-2021-44228 and T1190; stock rule 77 and its pcap found and read in full; [research.md](work/mmt-rule-generator/20261130-084941/research.md) lists the LDAP, RMI, DNS and CORBA lookups and five kinds of obfuscation. [attack-signal.md](work/mmt-rule-generator/20261130-084941/attack-signal.md) passed `check_attack_signal.py --explanation` at the first try.
3. **Rule**: [230.log4shell_jndi_injection.xml](rules/230.log4shell_jndi_injection.xml) checks `http.uri` and `http.user_agent` with the embedded functions and the 16 signatures of stock rule 77. The first version did not compile (two events in a `COMPUTE` property; `compile_rule` printed the error and crashed); the second compiled with `-Werror`.
4. **Test**: `test_rule.sh`, also with `--valgrind`: 1 alert on the stock rule-77 pcap (`check/pcap/77.log4shel_ldap_uri_params_ev0_1request.pcap`), 0 on `check/pcap/http_1flow_p30.pcap`. Stock rule 77 gives the same counts. No lab and no crafted pcap. `add_check.sh` added the rule-230 line to the existing `check/expect/77.log4shel_ldap_uri_params_ev0_1request.csv`; `regression.sh` stayed clean.
5. **Report**: [report.md](report.md), status `COMPLETE`, `check_attack_signal.py --report` → `RESULT PASS` after three edits of the rule's header comment. The report says itself that rule 230 "is a duplicate of rule 77" and ends on "No approval needed". The model also copied its files to `work/examples/2026-1130-log4shell-jndi-injection/`, with an earlier version of the report; that copy is not kept here (it repeats the files above and holds a copy of the stock rule-77 pcap).

## Independent check (not by the model)

[replay.sh](replay.sh) compiles the run's rule and stock rule 77 with `-Werror` in the image and replays both on the two repo pcaps the run used:

```text
rule 230: compile_rule exit=0 so=yes warnings_or_errors=0
rule 77: compile_rule exit=0 so=yes warnings_or_errors=0
77.log4shel_ldap_uri_params_ev0_1request.pcap: standalone_exit=0 rule230_alerts=1 rule77_alerts=1
http_1flow_p30.pcap: standalone_exit=0 rule230_alerts=0 rule77_alerts=0
```

The rule behaves like stock rule 77 on both pcaps. A diff of the two files shows the same fields, helper functions and signature list; rule 230 adds the header comment, `== 1` in the expression and a `NULL` check after `malloc`, rewords the descriptions and drops some code comments.

## How to read the COMPLETE

`secrulegen` takes the status from the first line of the report, and `live_run.sh` checks only that the listed rule compiles. By the skill's status rules (`references/final-report.md`) this run reads as PARTIAL: `research.md` lists variants (RMI, DNS, CORBA, several obfuscations) and the run tested one LDAP request from an existing repo trace, so the other variants are UNTESTED. The rule also adds no detection over the stock rule.

## The 30-minute model call

One model call (message 85 in [timing.tsv](timing.tsv)) returned an ordinary answer of 239 output tokens after 1,805 s. The other 63 calls and all the tool runs took 5.5 minutes together. The vLLM log shows what happened ([vllm-log-0852-0923.txt](vllm-log-0852-0923.txt)): from 08:52:34 to 09:22:36 UTC the server ran one request that generated without pause at 71 to 88 tokens/s, about 140,000 tokens, and completed no call; a new request on a new connection was then answered in 3 s. So the model did not stall: it generated for 30 minutes without ending its turn. `secrulegen` builds the client with no request timeout, no `max_tokens` and 2 retries, and does not stream (checked in the image), and the router in front of vLLM on the DGX gives up on an upstream that sends nothing for 1,800 s ([model.md](model.md)). The call ended after 1,805 s, which matches that limit, and the client's retry got an ordinary answer. The router's own log was not available to confirm the cut.

## What this says about local models

- **A local model can finish the skill.** Qwen3.6-35B-A3B on vLLM followed the steps, used the skill's scripts, fixed a rule that did not compile, and wrote a report the runner parsed. Without the runaway call the run takes 5.5 minutes; #53 measured 12.5 min for the first turn alone with `ollama:qwen3.6:35b-mlx` on a laptop.
- **The final status is the model's claim.** This `COMPLETE` stands for a copy of an existing rule tested on one existing trace. Nothing outside the model checks a status against the skill's rules; `live_run.sh` verifies the compile only. The alert counts above rest on the independent replay.
- **Gaps seen in the tooling** (not fixed here):
  - `secrulegen` sends no `max_tokens` and no request timeout to an OpenAI-compatible server, so one turn can run until the server or a proxy cuts it.
  - `docs/live-runs.md` and `live_run.sh` say a run without a Docker socket ends at most PARTIAL. Nothing enforces it: this run reported `COMPLETE`.

## Files

| Path | What |
|---|---|
| [model.md](model.md) | served model, weights revision, vLLM image digest, serve flags |
| `summary.md`, `result.json`, `compile.txt`, `preflight.txt`, `model.json` | `live_run.sh` output |
| `rules/` | the rule `live_run.sh` copied out of the run's container and compiled |
| `report.md` | the run's report, copied from `work/mmt-rule-generator/20261130-084941/report.md` so the record is laid out like those in `docs/live-runs/` |
| `work/` | the run's work dir, without the checkpoint database: brief, research, attack-signal explanation, report, regression lists, recorded question |
| `trace.md`, `timing.tsv` | every model turn (tokens in/out, finish reason) and tool call, and the time of the first checkpoint that holds each message |
| [dump_trace.py](dump_trace.py) | reads a run's checkpoint in the image and writes `trace.md` and `timing.tsv` (and the files the model wrote, for a run that lost them) |
| `replay.sh`, `replay.txt` | the independent compile and replay |
| `vllm-log-0852-0923.txt` | the vLLM server's engine-stats and request lines during the 30-minute model call |
