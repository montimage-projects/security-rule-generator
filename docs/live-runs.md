# Live runs

Runs of `secrulegen` with real models, in the container image. Each run is made with [`scripts/live_run.sh`](../scripts/live_run.sh), which starts the unattended command in the image, saves the JSON result and `report.md`, and then compiles every rule the run produced with `-Werror` itself, so the compile verdict does not depend on what the model reports.

```bash
docker build -t secrulegen:dev .
scripts/check_image.sh secrulegen:dev
scripts/live_run.sh --model ollama:<tag> --input CVE-2021-44228 --out <evidence dir>
```

The runs below use the image without a Docker socket: cyberlab labs are skipped, so the status is at most PARTIAL.

## Local model (Ollama or OpenAI-compatible)

Results pending: this section is filled from the `summary.md` that `scripts/live_run.sh` writes, once the run has been made.

| Date | Model (tag, digest) | `num_ctx` | Command | Final status | `report.md` | Rules compiled with `-Werror` | Evidence |
|---|---|---|---|---|---|---|---|

## Anthropic model

The COMPLETE run with an Anthropic model is tracked in [#57](https://github.com/luongnv89/security-rule-generator/issues/57).
