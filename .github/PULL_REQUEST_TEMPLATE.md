## Description

Brief description of the changes in this PR.

## Related Issue

Fixes #(issue number)

## Type of Change

- [ ] Bug fix (non-breaking change which fixes an issue)
- [ ] New feature (non-breaking change which adds functionality)
- [ ] Breaking change (changes the `secrulegen` public API, CLI, JSON result or exit codes)
- [ ] Skill change (`skills/<name>/`)
- [ ] New example run (`examples/`)
- [ ] Landing page / rule catalog
- [ ] Documentation update

## Checklist

- [ ] `uv run pytest -q` passes
- [ ] For each skill touched: `skills/<name>/scripts/selftest.sh` passes, `evals/evals.json` is up to date, and the `SKILL.md` frontmatter version is bumped
- [ ] For a new `examples/` run: it has an `ATTACK_OF` entry in `landing-page/scripts/build-catalog.mjs` and an entry in `landing-page/data/attack-references.json`, and `cd landing-page && npm run build` passes
- [ ] No host paths, personal data, API keys or tokens in `examples/` or anywhere else in the diff
- [ ] A line under `## Unreleased` in `CHANGELOG.md`
- [ ] Docs updated (`README.md`, `docs/`, the skill's `docs/README.md`) where behaviour changed

## Additional Notes

Any additional information that reviewers should know (for example the run status and evidence of a real run).
