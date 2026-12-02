# Changelog

## Unreleased

### Features
- CAPEC attack patterns become an optional, first-class reference in all six skills: the `References:` line and the report's **References.** may carry a CAPEC part (`References: ATT&CK T1110.001; CAPEC CAPEC-49; CVE none found`, or `CAPEC none found — searched: …`), confirmed by a page fetched in the run and never required, so existing rules still pass. `check_attack_signal.py` reads the line by part keyword, rejects a malformed CAPEC id and requires every CAPEC id on the line in the report; one `fetch_intel.py` now ships in every skill (the converters and `mmt-rule-review` no longer borrow mmt-rule-generator's), with `--capec` / `--bundle` and a CVE → CWE → CAPEC lookup (`fetch_intel.py <CVE-id> --capec`, `none` when no CWE or link exists); Snort 3 and Suricata 7 rules carry CAPEC ids as `reference:url,capec.mitre.org/data/definitions/<n>.html;`; the site's catalog badges CAPEC links "MITRE CAPEC" instead of "MITRE ATT&CK" (#87) @luongnv89

### Other Changes
- README: a "Three ways to run it" section (agent skill, command line, Python API) after the features, and "Run headless" becomes "Command line and Python API", with the Python API's results, step events, question callback and `build_graph()` as a LangGraph node; the Documentation table links the site's Getting started page @luongnv89
- The site shows the three ways to run the skills: a "Three ways to run it" band under the landing-page hero (agent skill, `secrulegen` command line, Python API) links to a restructured docs page with one part per way — agent-skill install and commands, CLI install, run modes, exit codes and the container image, and the Python API (`RuleAgent`, step events, question callbacks, `build_graph()` as a LangGraph node, driving the CLI from any other workflow) @luongnv89
- New logo and rename to SecRuleGen: a single-line infinity loop (the write-and-replay cycle) whose right lobe lets a Montimage-gold check out, with an outlined Source Sans 3 SemiBold wordmark; `assets/logo/` gets every SVG variant, PNG exports, `favicon.ico` and a rebuilt `brand-showcase.html`. The product name SecRulgen becomes SecRuleGen across the README, landing page and package metadata (the `secrulegen` CLI is unchanged), and every landing-page footer links to Montimage (https://www.montimage.eu) with its logo @luongnv89
- The landing page is rethemed to the new brand: brand ink `#141414` ground and Montimage gold `#E9AB34` as the one accent (links, focus rings, the scan line, COMPLETE badges), replacing terminal green; the status orange moves to `#FB7F4B` so PARTIAL and warning text stay apart from the gold @luongnv89
- The landing page moves from Vercel to GitHub Pages (https://montimage-projects.github.io/security-rule-generator/): `.github/workflows/pages.yml` builds and deploys it on pushes to `main` that touch `landing-page/`, `examples/` or `LICENSE`; `vercel.json` is removed. The catalog build skips the two 2026-11-30 runs that publish no catalog rule (an engine experiment and a local-model run whose rule duplicates stock rule 77), which had broken the site build @luongnv89

## v0.2.0 — 2026-12-01

### Features
- `mmt-rule-generator` folds the external review's engine lessons into the skill: `references/rule-syntax.md` corrects the counters row (`counter_min`/`counter_max` are parsed but never applied — the FSM update is commented out in upstream and the fork) and documents the upstream TCP flag zero filter, alert multiplicity (a k-event chain fires N−k+1 alerts over N matching packets) and window calibration; `scripts/fetch_intel.py --capec` lists the CAPEC attack patterns mapped to a technique id and Step 1 offers them as variant choices; window/threshold/rate rules get 2–3 candidate designs tested on the same traces (Steps 5–6); `scripts/flow_metrics.py` scores a run's alerts at flow level against a labelled CSV, and `references/research-and-evidence.md` gains CIC-DDoS2019 and TII-SSRC-23 with the labelling pitfalls (#71) @luongnv89
- `mmt-rule-generator` review round: `--capec` labels rows inherited via a parent technique `(via parent …)` and names the mapped sub-techniques when a parent has no direct mapping, `--bundle <path>` reuses a downloaded STIX bundle; `flow_metrics.py` reads naive CSV timestamps as UTC (`--ts-offset <hours>` corrects local-time datasets — CIC-IDS2017 → `--ts-offset 3`), warns on ambiguous day/month cells, counts unparseable alert lines as unmapped, never lets a timestamp-less flow win the tuple dedup, and warns on slashed cells with hour ≤ 8 (CIC-IDS2017 writes 12-hour times with no AM/PM marker); `examples/2026-11-30-engine-counters-multiplicity/` commits the rules, scapy script, Ethernet-linktype pcaps and README behind the counters and N−k+1 numbers (#71) @luongnv89
- Every rule a skill produces or reviews now carries threat-intelligence references: the MITRE ATT&CK technique ids and CVE ids of the attack it detects, each with its URL, or `none found — searched: …`. The lookup is a required part of the research step in all six skills, for every input and never from memory (`references/attack-signal.md` → *Finding the references*); the explanation gains a seventh part, **References.**, and the rule file a `References: ATT&CK …; CVE …` comment line (Snort 3 and Suricata 7 rules should also carry `reference:cve` and `reference:url,attack.mitre.org/…` options). `mmt-rule-review` records whether the original rule had them. `check_attack_signal.py` checks both lines, rejects malformed ids and rule ids missing from the report, and has eleven new selftest cases per skill. The 99 generated rules in `examples/` and the live-run bundles are backfilled, comments only, with ids taken from each bundle's files and `landing-page/data/attack-references.json` (#51) @luongnv89
- Every rule a skill produces or fixes now explains how the attack works and which network signal detects it, with sources: `references/attack-signal.md` in all six skills (attack, signal and why it is distinctive, rule logic, look-alikes, evasions, sources), written at design time as `$WORK/attack-signal.md`, copied into the report and, in short, into the rule file's header comment; `scripts/check_attack_signal.py` gates COMPLETE and has selftest cases. Every generated rule in `examples/` and in the live-run bundles is backfilled (comments only; the copies under `docs/live-runs/<run>/rules/` stay as the model wrote them, as compile evidence) (#62) @luongnv89
- Add `mmt-rule-review` skill: audit an existing mmt-security rule against a complaint (one sentence or a JSON feedback report), reproduce a false positive or a missed attack on lab traffic, fix the rule, and publish a measured review bundle (#48) @luongnv89
- Rule feedback schema (`skills/mmt-rule-review/assets/rule-feedback.schema.json`) and validator that treats the report as untrusted input: report XML is compared, never compiled; paths are confined to the work dir; the original is fetched from the declared origin only (#48) @luongnv89
- Worked examples: four upstream rules reviewed end to end — rule 1 (SSH brute force, git-over-SSH false positive), rule 44 (TCP ACK scan), rule 56 (SYN flood), rule 77 (Log4Shell false negative) — `examples/2026-11-24-review-*/` (#48) @luongnv89
- Landing-page catalog gains the `reviewed` role and the `WONT_FIX` status: reviewed rules carry their origin (upstream, fork or generated) and a review status (#48) @luongnv89
- Triage of all 94 rules of the montimage-projects/mmt-security fork (static audit, compile gate, check coverage map: 131 hypotheses ranked for `mmt-rule-review`) — `examples/2026-11-25-triage-fork-rules/` @luongnv89
- Add `secrulegen`, a LangGraph agent (deepagents) with a Python API (`RuleAgent`, `build_graph`) and a CLI (`run`, `resume`, `list`, `doctor`, `preflight`, `eval`) that runs the skills in `skills/` headless with any LLM provider (Anthropic, vLLM or another OpenAI-compatible server, Ollama): unattended and interactive modes, read-only skills, a gate on push, pull-request and issue commands, per-step stream coverage, a container image, an Anthropic live-run record, and `docs/api.md` (#53) @luongnv89
- Worked examples: four fork rules reviewed end to end, all PARTIAL — rule 229 (DICOM offset-0 PDU parse, field report #28), rule 40 (slow and rate-capped SYN scans), rule 25 (overlapping fragments with IP ID 0), rule 214 (every A-ABORT alerted) — `examples/2026-11-25-review-*/` @luongnv89
- `scripts/live_run.sh --docker-socket`: run with the host Docker socket so cyberlab labs start (same-path checkout, cyberlab and work dir; `doctor` must pass before any model call), and a recorded COMPLETE `mmt-rule-generator` run with `anthropic:claude-sonnet-5-5` and a cyberlab FTP lab (T1110.001, rule 230) in `docs/live-runs/2026-11-26-anthropic-labs/`, kept as a playbook (input, workflow with the tool-call trace, output) in `examples/2026-11-26-secrulegen-ftp-password-guessing/` (#57) @luongnv89
- Worked example: generated rule 313 (TII-SSRC-23 TCP FIN/Maimon scan) reviewed end to end, PARTIAL — false positives on ordinary connection closes removed, two measured evasions and one remaining false positive declared — `examples/2026-11-25-review-rule313-fin-scan-fp/` (#60) @luongnv89
- Recorded local-model run: an unattended `mmt-rule-generator` run on CVE-2021-44228 with `openai:montimage-dgx-spark` (Qwen3.6-35B-A3B NVFP4 on vLLM, NVIDIA DGX Spark) through `scripts/live_run.sh`. It ended `COMPLETE` in 36 minutes with a rule that compiles with `-Werror`; the rule is a rewrite of stock rule 77, so the run reads as PARTIAL under the skill's status rules. `docs/live-runs.md` (*Local model*) has the outcome; `examples/2026-11-30-secrulegen-local-model-vllm/` has the `live_run.sh` output, the report, the tool-call trace read from the checkpoint (`dump_trace.py`), the rule, and an independent compile and replay (#58) @luongnv89
- `secrulegen`: a maximum of output tokens and a request timeout per model call — `max_tokens=` / `request_timeout=` on `RuleAgent` and `resolve_model`, `--max-tokens` / `--request-timeout` on the CLI, `SECRULEGEN_MAX_TOKENS` / `SECRULEGEN_REQUEST_TIMEOUT` — passed to the OpenAI-compatible, Anthropic and Ollama clients. OpenAI-compatible models default to 32768 tokens (or a quarter of `--context-window`, reserved out of the window deepagents sees), 900 s per attempt and one retry; Ollama to `num_predict` 32768 and 1800 s between streamed chunks. A reply cut at the limit yields a `model_limit` event and the run asks the model to continue, at most three times; a call that times out after its retries yields a `model_limit` event and ends `ERROR` with a reason naming `request_timeout`. `scripts/live_run.sh` takes both options and records them in `summary.md` (#68) @luongnv89
- `secrulegen` checks a reported COMPLETE instead of taking it from the report's first line: for `mmt-rule-generator` the result keeps `status` and adds `checked_status` and `checks` — every listed rule compiles with `-Werror`, `check_attack_signal.py --report` passes (a report without the labelled explanation fails it; `legacy_reports=True` skips it, for recorded reports), the Checks table has no `UNTESTED` or failing row, and a Docker daemon is reachable (no labs: at most PARTIAL). The CLI prints a `checked:` line and `scripts/live_run.sh` writes the reported and checked status to `summary.md`. The #58 report is not a checked COMPLETE; the #57 report is (#70) @luongnv89
- `scripts/live_run.sh` keeps the files a run added or changed in the mmt-security checkout, whatever its status (a `NO_REPORT` or `ERROR` run lists no rule, and without `--docker-socket` the checkout went away with the container): `checkout-changes/` holds every file committed, modified or left untracked since the commit at the start of the run (rules, `check/` files, lab scripts and pcaps), `checkout-changes.txt` their paths, and `compile-unlisted.txt` the `-Werror` verdict of each rule file there that `result.json` does not list; `summary.md` lists both, and the exit codes keep their meaning (#69) @luongnv89
- Worked example: rule 309 (TII-SSRC-23 HTTP request flood) reviewed end to end on a field report, PARTIAL — the single global counter now counts per target server in 1 s buckets, which silences the apt-mirror and Tailscale captive-portal false positives while keeping 4 of 4 attack traces; one client at 20+ requests per second to one server still alerts — `examples/2026-11-25-review-rule309-http-flood-fp/` (#56) @luongnv89
- Landing-page catalog lists every engine's rules, not only `rules/` dirs: it scans `rules-*` and `*-rules` dirs, resolves the engine from the dir name, credits each rule to its generator skill, and falls back to the examples table's Result column for the status @luongnv89

### Bug Fixes
- `secrulegen`: a model turn with no text and no tool call no longer ends the run as `NO_REPORT` when no report exists yet. The runner asks the model to continue, at most three times per run in both modes, and yields a `nudge` event each time; past the limit the result is `NO_REPORT` with a reason that names the empty turns (#67) @luongnv89
- `flow_metrics.py`: the 12-hour-clock warning names only a timestamp cell that parsed. A cell like `07/13/2017 3:30` fails the day-first parse and is never read, so it is no longer given as the example of a cell "read 12 h early"; when no early-hour cell parses, the warning does not print (#73) @luongnv89
- Landing page: the skills repository is private, so install commands and GitHub links now point to a "shared on request" contact instead of failing for visitors; `mailto:` and `#anchor` links render as links, and mailto bodies with parentheses are no longer truncated (#46, #47) @luongnv89
- Landing page: the skills table shows the versions from each `SKILL.md` frontmatter, and dated release entries no longer render the "release date" placeholder @luongnv89

### Other Changes
- Property tests for fixed bugs, z3 invariant models and a benchmark harness (#79) @luongnv89
- Vercel deployment config for the landing page (builds from the repo root, skips pushes that touch neither `landing-page/` nor `examples/`) @luongnv89

**Full Changelog**: https://github.com/montimage-projects/security-rule-generator/compare/v0.1.0...v0.2.0

## v0.1.0 — 2026-11-20

First release: **SecRuleGen** — agent skills that write tested network-detection rules for mmt-security, Snort 3 and Suricata 7, and convert Snort and Suricata rules into mmt-security rules.

### Features
- Add `mmt-rule-generator` skill: attack description, CVE or ATT&CK id → tested mmt-security XML rule @luongnv89
- Add `snort-rule-generator` skill for Snort 3 rules (#9, #12) @luongnv89
- Add `suricata-rule-generator` skill for Suricata 7 rules (#8, #15) @luongnv89
- Add `snort-to-mmt-rule` skill: convert Snort 3 (or Snort 2) rules to mmt-security (#11, #14) @luongnv89
- Add `suricata-to-mmt-rule` skill: convert Suricata rules to mmt-security (#10, #13) @luongnv89
- Lease lab traffic from the cyberlab skill instead of built-in Docker labs (#4) @luongnv89
- Compare generated rules with existing rules and external traces before finalizing (#33, #38) @luongnv89
- mmt-rule-generator: read the DPI version from the SDK, keep run artifacts in the checkout, confirm before opening PRs/issues (#27) @luongnv89
- Add landing page and rule catalog (#24) @luongnv89
- Worked examples: Danfoss StoreView auth bypass (run 230), BroadWorks OCI-P XXE including an OCI-P MMT-DPI plugin variant that catches split-segment DOCTYPE (runs 231/232), and an end-to-end cyberlab rerun (#1, #2, #6, #22) @luongnv89
- Worked examples: TII-SSRC-23 three-engine evaluation with flow-level validation, full-pcap report, comparison against public rulesets (ET Open, Snort community) and an interactive attribution report (#29, #30, #31, #32) @luongnv89
- Worked example: Cisco Expressway CVE-2026-76466 three-engine run bundle (#39) @luongnv89

### Bug Fixes
- `suricata-to-mmt-rule`: grade `dsize`, `bsize` and ports per protocol instead of marking them COMPLETE on icmp/udp/ip rules (#16, #17) @luongnv89
- `snort-rule-generator`: fail fast on classic content modifiers and document Snort 3 content parameters (#43) @luongnv89
- `mmt-rule-generator`: add an engine sanity gate (opaque SIGSEGV on ABI-mismatched `mmt_sec_standalone`) and a stale-expect guard in `add_check.sh` (#35, #36, #44) @luongnv89
- Check that `asm deps` exists before use (asm 2.7.0 lacks it) and fall back to a local cyberlab checkout (#45) @luongnv89
- `mmt-rule-generator`: align the no-cyberlab fallback wording with external-trace testing (#40) @luongnv89
- Renumber the BroadWorks OCI-P XXE example rule from 231 to 232 (#26) @luongnv89

### Documentation
- Add the SecRuleGen logo set and a theme-independent banner in the README (#20, #21, #23) @luongnv89

### Other Changes
- Rename the repository to `security-rule-generator` and move the skills under `skills/` (#18) @luongnv89
- Ignore local agent skill installs (`.agents`, `.claude`, `.hermes`) (#42) @luongnv89
- Add agents skill copy, local settings and experiment screenshots @luongnv89

### New Contributors
- @luongnv89 made their first contribution in #1

**Full Changelog**: https://github.com/montimage-projects/security-rule-generator/commits/v0.1.0
