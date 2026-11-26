# Live runs

Runs of `secrulegen` with real models, in the container image. Each run is made with [`scripts/live_run.sh`](../scripts/live_run.sh), which starts the unattended command in the image, saves the JSON result and `report.md`, and then compiles every rule the run produced with `-Werror` itself, so the compile verdict does not depend on what the model reports.

```bash
docker build -t secrulegen:dev .
scripts/check_image.sh secrulegen:dev
scripts/live_run.sh --model anthropic:<model-id> --api-key-file <key file> \
  --input CVE-2021-44228 --out <evidence dir>
# with cyberlab labs: mount the host Docker socket (root on the Docker host)
scripts/live_run.sh --model anthropic:<model-id> --api-key-file <key file> --docker-socket \
  --input '<ATT&CK id or CVE>' --out <evidence dir on a path Docker can share>
```

Without `--docker-socket` the run uses the image without a Docker socket: cyberlab labs are skipped, so the status is at most PARTIAL. With `--docker-socket` the script copies the image's mmt-security checkout and cyberlab into the evidence directory, mounts that directory at the same absolute path inside the container (lab containers resolve bind mounts on the host), and makes no model call unless `secrulegen doctor` exits 0.

## Anthropic model

| Date | Model | Command | Final status | `report.md` | Rules compiled with `-Werror` | Evidence |
|---|---|---|---|---|---|---|
| 2026-11-26 | `anthropic:claude-sonnet-5-5` | `secrulegen run mmt-rule-generator 'T1110.001 — password guessing against an FTP server: many failed logins (530 replies) from one client within a short time' --unattended --json --model anthropic:claude-sonnet-5-5 --work <run dir>/work --checkout <run dir>/mmt-security` (host Docker socket mounted) | **COMPLETE** | [report.md](live-runs/2026-11-26-anthropic-labs/report.md) | PASS: [`rules/230.ftp_password_guessing.xml`](live-runs/2026-11-26-anthropic-labs/rules/230.ftp_password_guessing.xml) | [summary](live-runs/2026-11-26-anthropic-labs/summary.md), [result](live-runs/2026-11-26-anthropic-labs/result.json), [compile output](live-runs/2026-11-26-anthropic-labs/compile.txt), [independent replay](live-runs/2026-11-26-anthropic-labs/replay.txt), [doctor](live-runs/2026-11-26-anthropic-labs/doctor.txt), [questions](live-runs/2026-11-26-anthropic-labs/questions.md), [lab](live-runs/2026-11-26-anthropic-labs/lab/) |
| 2026-11-25 | `anthropic:claude-sonnet-5-5` | `secrulegen run mmt-rule-generator 'CVE-2021-44228' --unattended --json --model anthropic:claude-sonnet-5-5 --work /out/work` | PARTIAL | [report.md](live-runs/2026-11-25-anthropic/report.md) | PASS: [`rules/230.log4shell_jndi_lookup.xml`](live-runs/2026-11-25-anthropic/rules/230.log4shell_jndi_lookup.xml) | [summary](live-runs/2026-11-25-anthropic/summary.md), [result](live-runs/2026-11-25-anthropic/result.json), [compile output](live-runs/2026-11-25-anthropic/compile.txt), [questions](live-runs/2026-11-25-anthropic/questions.md), [preflight](live-runs/2026-11-25-anthropic/preflight.txt) |

The evidence is curated: it keeps the report, result, questions, produced rule and compile verdict, but not bulky pcaps/comparison outputs. The run used image `secrulegen:dev` (`sha256:a3957d6e3ae30a904d494ca11c5552a54dee972e24ff11c23542bf7af1379e70`) without a Docker socket. Its final status is PARTIAL because cyberlab labs were unavailable and the rule uses a raw TCP-payload DPI workaround; the details and test evidence are in the recorded report.

**2026-11-26, with labs ([#57](https://github.com/luongnv89/security-rule-generator/issues/57)).** Same model, image `secrulegen:issue57` (`sha256:477991281f0a3fafaebcfdc3aa1fa1786dfed39227eb29e5a8d5c7a351b2431a`, built from `main` at `40098e4`) with the host Docker socket mounted, on Docker Desktop (macOS, arm64). The input is MITRE ATT&CK T1110.001 on FTP, chosen because MMT-DPI extracts `ftp.packet_response_code` natively and cyberlab has an FTP brute-force lab; Log4Shell needs a raw-payload DPI workaround, which caps a run at PARTIAL even with labs. `doctor` exited 0 before the model call. The run took about 8 minutes and ended COMPLETE: rule 230 (5 replies `530` from one server to one client within 60 s) alerts 4 times on the lab attack capture (one connection per guess, 8 failures) and 5 times on the session capture (3 guesses per connection, 9 failures), and stays silent on the two benign lab captures (one good login; one typo then a good login). Those counts were checked outside the model: [`replay.txt`](live-runs/2026-11-26-anthropic-labs/replay.txt) recompiles the rule with `-Werror` and replays the four recorded pcaps with `mmt_sec_standalone` ([`replay.sh`](live-runs/2026-11-26-anthropic-labs/replay.sh)). The lab's pcaps, provenance files, `verify.json` and mission sources are kept under [`lab/`](live-runs/2026-11-26-anthropic-labs/lab/); [`docker-leftovers.txt`](live-runs/2026-11-26-anthropic-labs/docker-leftovers.txt) (the difference between the Docker container and network listings taken before and after the run) is empty: no lab container or network was left behind. In the recorded files the host directory of the run is written `<run dir>`. The two design answers in `questions.md` are the recorded unattended defaults.

## Local model (Ollama or OpenAI-compatible)

The run with a local model is tracked in [#58](https://github.com/luongnv89/security-rule-generator/issues/58). It uses the same script:

```bash
scripts/live_run.sh --model ollama:<tag> --num-ctx 32768 --input CVE-2021-44228 --out <evidence dir>
```
