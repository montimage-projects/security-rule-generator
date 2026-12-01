# Deployment

This repository ships three things: the `secrulegen` container image, the landing-page site and GitHub releases. The skills themselves are installed straight from the repository with `npx skills` or `asm` (see the README's *Install*).

## Container image

The [`Dockerfile`](../Dockerfile) is a multi-stage Ubuntu build that holds everything a run needs: MMT-DPI in `/opt/mmt/dpi`, an mmt-security checkout in `/home/agent/mmt-security` with `compile_rule`, `mmt_sec_standalone` and `rule_info` built, cyberlab in `/opt/cyberlab`, the six skills in `/skills` (owned by root), the Docker CLI and an unauthenticated `gh`. It runs as the non-root user `agent` with `ENTRYPOINT ["secrulegen"]`.

```bash
docker build -t secrulegen:dev .
scripts/check_image.sh secrulegen:dev
docker run --rm secrulegen:dev list
docker run --rm secrulegen:dev doctor
```

No image is published to a registry today: build it from the repository.

### Build arguments

| Argument | Default | What it pins |
|---|---|---|
| `UBUNTU_VERSION` | `24.04` | base image of every stage |
| `DOCKER_CLI_VERSION` | `29.0.2` | the Docker CLI copied into the image |
| `UV_VERSION` | `0.13.9` | uv, used to install `secrulegen` from `uv.lock` |
| `MMT_DPI_REF` | `d9775bf…` | Montimage/mmt-dpi v1.11.0 |
| `MMT_SECURITY_REF` | `a78a4fd…` | Montimage/mmt-security `main` on 2026-11-25 |
| `CYBERLAB_REF` | `530002f…` | montimage-projects/cyberlab v1.4.0 |
| `AGENT_UID` | `1000` | uid of the `agent` user; on a Linux host use `--build-arg AGENT_UID=$(id -u)` so it can write to a mounted work dir |

To bump a pin, change the commit and its comment in the `Dockerfile`, rebuild, and rerun `scripts/check_image.sh`.

### Runtime environment

The image sets `MMT_DPI_DIR=/opt/mmt/dpi`, `LD_LIBRARY_PATH=/opt/mmt/dpi/lib`, `CYBERLAB_DIR=/opt/cyberlab`, `SECRULEGEN_SKILLS_DIR=/skills` and `SECRULEGEN_CHECKOUT=/home/agent/mmt-security`. The other `SECRULEGEN_*` variables (model, endpoint, key file, context window, work dir…) are listed in [api.md, *Environment variables*](api.md#environment-variables).

### Security notes

- **The container is the sandbox.** The agent's shell has no isolation of its own. Run one skill run per container (the test harness writes fixed files under `/tmp`), and not on a shared host.
- **No push credentials.** `gh` is not authenticated, and unattended runs never push, open a pull request or file an issue.
- **The Docker socket is root on the host.** Without it (the default), cyberlab labs and the Snort and Suricata containers cannot start, so runs are at most PARTIAL and `secrulegen doctor` reports `DEGRADED`. Mounting `/var/run/docker.sock` lets labs run as sibling containers, and gives the container root on the host. Directories the labs use must be mounted at the same absolute path inside and outside; `scripts/live_run.sh --docker-socket` sets that up. Details: [api.md, *Container image*](api.md#container-image).

## Running with a model

`--model PROVIDER:MODEL` (or `SECRULEGEN_MODEL`) is required; no model is built in.

| Provider | Example |
|---|---|
| Anthropic | `--model anthropic:<model-id> --api-key-file /run/secrets/anthropic.key`, with the key file mounted read-only |
| vLLM or another OpenAI-compatible server | `--model openai:<served-model-name> --base-url http://vllm:8000/v1 --context-window 32768` |
| Ollama | `--model ollama:<tag>` with `-e OLLAMA_HOST=http://host.docker.internal:11434` (or `--base-url`) |

To reach a model server on the host from the container, add `--add-host=host.docker.internal:host-gateway`:

```bash
mkdir -p work
docker run --rm --add-host=host.docker.internal:host-gateway \
  -v "$PWD/work:/work" -e OLLAMA_HOST=http://host.docker.internal:11434 \
  secrulegen:dev run mmt-rule-generator CVE-2021-44228 --unattended --json \
  --model ollama:<tag> --work /work/run1
```

`scripts/live_run.sh --model PROVIDER:MODEL [--docker-socket] [--api-key-file FILE] …` wraps such a run and keeps its evidence (result, report, rules, an independent `-Werror` compile of each rule). Recorded runs: [live-runs.md](live-runs.md).

## Landing page

GitHub Pages serves the site at https://montimage-projects.github.io/security-rule-generator/. [`.github/workflows/pages.yml`](../.github/workflows/pages.yml) builds it on every push to `main` that touches `landing-page/`, `examples/` or `LICENSE`, and on manual dispatch (Actions → pages → Run workflow):

| Setting | Value |
|---|---|
| Node | 22 |
| Install | `npm ci` in `landing-page/` |
| Build | `npm run build` in `landing-page/` |
| Artifact | `landing-page/dist` |
| Deploy | `actions/deploy-pages` (environment `github-pages`) |

Pages must be enabled once, with source GitHub Actions (Settings → Pages, or `gh api -X POST repos/montimage-projects/security-rule-generator/pages -f build_type=workflow`).

The build regenerates the rule catalog from `examples/`, so a new example run redeploys the site. The site uses relative links (`base: "./"`), so `landing-page/dist` can also be served from any static host.

## Releases

1. Bump the version in `pyproject.toml` and `landing-page/package.json` (`uv lock` refreshes `uv.lock`).
2. Move the `## Unreleased` entries of [CHANGELOG.md](../CHANGELOG.md) under a new `## vX.Y.Z — YYYY-MM-DD` section.
3. Commit (`chore(release): vX.Y.Z`), tag `vX.Y.Z`, push the tag and create the GitHub release from the changelog section.

Skill versions (the `version` in each `SKILL.md` frontmatter) are bumped with the skill change, independently of the project version.

`secrulegen` is not published on PyPI. Install it from a checkout:

```bash
uv tool install .     # or: pipx install .
```
