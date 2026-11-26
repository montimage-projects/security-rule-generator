# Live runs

Runs of `secrulegen` with real models, in the container image. Each run is made with [`scripts/live_run.sh`](../scripts/live_run.sh), which starts the unattended command in the image, saves the JSON result and `report.md`, and then compiles every rule the run produced with `-Werror` itself, so the compile verdict does not depend on what the model reports.

```bash
docker build -t secrulegen:dev .
scripts/check_image.sh secrulegen:dev
scripts/live_run.sh --model anthropic:<model-id> --api-key-file <key file> \
  --input CVE-2021-44228 --out <evidence dir>
```

The runs below use the image without a Docker socket: cyberlab labs are skipped, so the status is at most PARTIAL.

## Anthropic model

| Date | Model | Command | Final status | `report.md` | Rules compiled with `-Werror` | Evidence |
|---|---|---|---|---|---|---|
| 2026-11-25 | `anthropic:claude-sonnet-5-5` | `secrulegen run mmt-rule-generator 'CVE-2021-44228' --unattended --json --model anthropic:claude-sonnet-5-5 --work /out/work` | PARTIAL | [report.md](live-runs/2026-11-25-anthropic/report.md) | PASS: [`rules/230.log4shell_jndi_lookup.xml`](live-runs/2026-11-25-anthropic/rules/230.log4shell_jndi_lookup.xml) | [summary](live-runs/2026-11-25-anthropic/summary.md), [result](live-runs/2026-11-25-anthropic/result.json), [compile output](live-runs/2026-11-25-anthropic/compile.txt), [questions](live-runs/2026-11-25-anthropic/questions.md), [preflight](live-runs/2026-11-25-anthropic/preflight.txt) |

The evidence is curated: it keeps the report, result, questions, produced rule and compile verdict, but not bulky pcaps/comparison outputs. The run used image `secrulegen:dev` (`sha256:a3957d6e3ae30a904d494ca11c5552a54dee972e24ff11c23542bf7af1379e70`) without a Docker socket. Its final status is PARTIAL because cyberlab labs were unavailable and the rule uses a raw TCP-payload DPI workaround; the details and test evidence are in the recorded report.

A COMPLETE run with labs (Docker socket mounted) is tracked in [#57](https://github.com/luongnv89/security-rule-generator/issues/57).

## Local model (Ollama or OpenAI-compatible)

The run with a local model is tracked in [#58](https://github.com/luongnv89/security-rule-generator/issues/58). It uses the same script:

```bash
scripts/live_run.sh --model ollama:<tag> --num-ctx 32768 --input CVE-2021-44228 --out <evidence dir>
```
