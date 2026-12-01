---
name: Bug Report
about: Report a bug in a skill, secrulegen, the container image or the site
title: '[BUG] '
labels: bug
assignees: ''
---

<!-- Security issue? Do not open a public issue: see SECURITY.md. -->
<!-- Before pasting logs, remove host paths, API keys, tokens and any personal data. -->

## Bug Description

A clear and concise description of what the bug is.

## Component

- [ ] Skill (name and version from its `SKILL.md` frontmatter): 
- [ ] `secrulegen` (output of `secrulegen --version`): 
- [ ] Container image (`Dockerfile`, `scripts/check_image.sh`, `scripts/live_run.sh`)
- [ ] Landing page / rule catalog
- [ ] Docs

## Steps to Reproduce

1. Input given to the skill (attack description, CVE, ATT&CK id, rule text or feedback report): 
2. Command or agent prompt (for example `/mmt-rule-generator CVE-2021-44228` or `secrulegen run ...`): 
3. What happened next: 

## Expected Behavior

What you expected to happen.

## Actual Behavior

What actually happened instead: the report's status line (COMPLETE / PARTIAL / BLOCKED / WONT_FIX / NO_REPORT), the `secrulegen` exit code, the failing check or error message.

## Environment

- Agent: [Claude Code / Pi / other / headless `secrulegen`]
- Model (`PROVIDER:MODEL`, never a key): 
- Engine: [MMT (mmt-security) / Snort 3 / Suricata 7]
- MMT-DPI version, if relevant: 
- OS and Docker version: 
- `secrulegen doctor` output, if you use secrulegen: 

## Additional Context

Anything else: the `report.md`, `questions.md` or the relevant part of the run log.
