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

Results pending: this section is filled from the `summary.md` that `scripts/live_run.sh` writes, once the run has been made.

| Date | Model | Command | Final status | `report.md` | Rules compiled with `-Werror` | Evidence |
|---|---|---|---|---|---|---|

A COMPLETE run with labs (Docker socket mounted) is tracked in [#57](https://github.com/luongnv89/security-rule-generator/issues/57).

## Local model (Ollama or OpenAI-compatible)

The run with a local model is tracked in [#58](https://github.com/luongnv89/security-rule-generator/issues/58). It uses the same script:

```bash
scripts/live_run.sh --model ollama:<tag> --num-ctx 32768 --input CVE-2021-44228 --out <evidence dir>
```
