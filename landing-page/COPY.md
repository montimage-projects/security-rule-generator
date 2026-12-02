# SecRuleGen site copy

Source of truth for the words on the site. Section eyebrows on the page (The problem, The skills, How it works, FAQ) are structure labels. Every fact traces to `README.md`, `examples/`, or `skills/*/` in this repo; gaps are marked `[proof needed — …]`.

```
LANDING PAGE COPY
Product/Service: SecRuleGen (security-rule-generator)
Framework: PAS

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
HERO SECTION
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Headline: Detection rules proven on attack and benign traces

Subheadline: An AI agent can write a Snort, Suricata or mmt-security rule in seconds, and nothing tells you whether it fires. SecRuleGen's six agent skills treat a rule that only compiles as a draft: each one replays the rule on attack and benign traffic and reports what it saw. Run them in your coding agent, from the command line, or through the Python API.

CTA Button: "Get the six skills"
Secondary CTA: "Browse the rule catalog"

Trust Bar:
  33/36 graded checks passed in eval iteration 5 (mmt-rule-generator v1.4, fresh unattended agent per eval)
  Hero panel, "Before a rule ships": Every rule is tested on attack and benign traces before it ships.
    Attack trace: The rule must raise an alert on traffic that carries the attack.
    Benign trace: The rule must stay silent on normal traffic of the same protocol.
    PARTIAL when unproven: When a skill cannot prove both, it marks the rule PARTIAL and says why.
    Caption: The traces and test details are public: open a rule in the rule catalog and choose Run files.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
THREE WAYS TO RUN IT (band under the hero)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Eyebrow: Three ways to run it
Heading: In your agent, from a terminal or inside your own agentic workflow
Intro: All three run the same skill workflow and end with the same rule, report and evidence.
Card 1 [Icon: bot] As an agent skill — Install the six skills in Claude Code or any agent that loads skill folders, then type the skill's name in the target repository. Code: /mmt-rule-generator CVE-2021-44228. Link: "Install the skills" (docs.html#skill)
Card 2 [Icon: terminal] From the command line — secrulegen runs the same skills with no interactive agent, on Anthropic, vLLM or another OpenAI-compatible server, or Ollama. JSON output and one exit code per status make it scriptable in CI. Code: secrulegen run mmt-rule-generator CVE-2021-44228 --json --model ollama:<tag>. Link: "Use the CLI" (docs.html#cli)
Card 3 [Icon: workflow] Through the Python API — Call RuleAgent from your own agent or pipeline, stream an event per step, answer approvals in code, or add build_graph() as a node in your LangGraph workflow. Code: agent.run("mmt-rule-generator", "CVE-2021-44228"). Link: "Use the Python API" (docs.html#python-api)
Source: README "Command line and Python API", docs/api.md. "API" is the Python API; there is no HTTP endpoint.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
PROBLEM
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Writing the rule takes seconds. Proving it fires is the slow part, and these failures stay silent until traffic hits them. Each one below was found while testing these skills.

Scenario 1: The mixed boolean `a == 2 || b == 18 && c > 0` compiles silently into wrong C, and `compile_rule` exits 0 even when gcc fails.
Scenario 2: mmt-security's rule 77 for Log4Shell raises 0 alerts on the canonical `${jndi:ldap://…}` request.
Scenario 3: On a real nginx HTTP/2 Rapid Reset capture, tshark counts 100 RST_STREAM frames and MMT-DPI v1.10.1 reports 0, because its http2 dissector reads only the first frame per TCP segment.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
AGITATE
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

In a ruleset, a rule that can never fire looks exactly like one that works.

Consequence 1: Crafted pcaps compress timing. vsftpd waits about 1 s per failed login, so a brute-force window that passes on a crafted trace can miss the real server.
Consequence 2: A hand conversion from Snort or Suricata to mmt-security can drop a `nocase` or widen a header-field match to the whole payload, and no engine compares the two rules' alerts.
Consequence 3: A one-frame-per-segment test pcap hides a dissector gap that a real capture exposes, so the rule passes review and misses the attack.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SOLUTION
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Heading: Six agent skills. Five write or convert a rule in one workflow: preflight, intake, research, design, feasibility, write, test, integrate, report, PR.
Intro: The sixth closes the loop: when a deployed rule raises false alerts or misses an attack, mmt-rule-review reproduces the problem, fixes the rule and reports the alert counts before and after. Its own workflow: preflight, input, fetch the original rule, audit, review, fix, verify, report, hand-off.

Skills (README.md table):
  mmt-rule-generator 1.6.3 — Attack description, CVE or ATT&CK id → mmt-security XML rule
  snort-rule-generator 1.0.0 — Attack description, CVE or ATT&CK id → Snort 3 rule
  suricata-rule-generator 1.0.0 — Attack description, CVE or ATT&CK id → Suricata 7 rule
  suricata-to-mmt-rule 1.0.0 — Suricata rule → mmt-security XML rule
  snort-to-mmt-rule 1.0.0 — Snort 3 (or Snort 2) rule → mmt-security XML rule
  mmt-rule-review 1.0.0 — Complaint about a deployed mmt-security rule → fixed rule, with alert counts before and after

Feature 1: Every rule ships with its evidence: alert counts on the attack and benign traces, the sha256 of each pcap, and a RESULT line you can re-run.
Feature 2: Test traffic comes from cyberlab, an isolated Docker lab that runs the attack against a real server, such as ProFTPD, and records each capture with its provenance.
Feature 3: The converters replay the original rule in Suricata 7.0.17 or Snort 3.7.3.0 and the converted rule in mmt-security on the same traces. They pass only when both engines alert on the attack and both stay silent on the benign trace.
Feature 4: When MMT-DPI cannot see a field the rule needs, mmt-rule-generator writes a request for the MMT-DPI maintainers instead of a rule that can never fire.
Feature 5: Snort and Suricata run in pinned Docker containers with no network, no capabilities and a read-only filesystem; MMT runs in its own Linux container, never on the host.
Feature 6: mmt-rule-review audits a rule you already run: it reproduces your false positive or missed attack on lab traces, fixes the rule, and reports the alert counts before and after — a fix that detects less on any trace, still raises a false alert or was not measured comes out PARTIAL, and an unprovable fix comes out WONT_FIX with the measured evidence.

Why it beats alternatives: A chat assistant hands you rule text. These skills hand you the rule, the traces it was replayed on and the alert counts, and they stop at PARTIAL when they cannot prove it.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
HOW IT WORKS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Heading: From a CVE id to a registered, tested rule
Step 1: [Icon: terminal] — Install the six skills from the public repo with `npx skills` or `asm`, and add cyberlab for lab traffic.
Step 2: [Icon: message] — Start your agent in the target repo and type `/mmt-rule-generator CVE-2021-44228`, or paste a Snort or Suricata rule into a converter.
Step 3: [Icon: flask] — The skill researches the attack, checks the engine can see the fields, writes the rule and replays it on attack and benign traces.
Step 4: [Icon: pull request] — It registers the rule in the repo's test suite and writes a report. It opens a PR only when you said `PR: yes`.

CTA: "Read the install guide"

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SOCIAL PROOF
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

mmt-rule-generator evals, one fresh unattended agent per eval:
  Iteration 1 (v1.0) 48/63 graded checks passed (80%), mean run time 734 s
  Iteration 5 (v1.4) 33/36 graded checks passed (92%), mean run time 342 s
Generated vs original mmt-security rules, alerts on the same pcaps: ARP spoofing 4 = 4, Log4Shell 1 = 1, data-in-SYN identical on 4 pcaps.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
PRICING
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Not applicable: Apache-2.0, open source on GitHub. Section omitted from the page.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
FAQ
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Heading: Questions engineers ask first
Q: Which agents can run the skills?
A: Any agent that loads skill folders: install the skills under `~/.agents/skills/` or a project's `.claude/skills/`. The mmt-rule-generator evals ran on a Pi agent. With no such agent, run them with `secrulegen`, from the command line or from Python.

Q: Can I plug it into my own agent workflow?
A: Yes. From Python, `RuleAgent` runs a skill and returns its status, rule paths and evidence, `stream()` yields an event per step, and `build_graph()` returns the compiled LangGraph graph to add as a node. From anything else, run `secrulegen run <skill> <input> --json` and read the JSON and the exit code. Unattended runs never push, open a pull request or file an issue.

Q: A deployed rule raises false alerts. Can a skill fix it?
A: Yes, for mmt-security rules. Type `/mmt-rule-review review and fix the rule 56, there are so many false positive`: one sentence is enough, and a report file with evidence is better. The skill reproduces the problem, finding its own traces when you send none, explains the root cause and writes a fixed rule. A fix that lowers detection, or whose detection was not measured, is reported PARTIAL with the numbers, never COMPLETE.

Q: Do I need Docker?
A: Yes. MMT, Snort and Suricata run only inside Linux containers that the skills build and pin.

Q: Where does the test traffic come from?
A: From the cyberlab skill, which captures attack and benign traces in an isolated Docker lab. mmt-rule-generator can also use pcaps from the repo or public sources; without cyberlab it falls back to a crafted pcap labelled synthetic. The Snort and Suricata generators stop at PARTIAL instead of faking traffic.

Q: What if the engine cannot see the field the rule needs?
A: mmt-rule-generator writes a feature request for the MMT-DPI maintainers. The Snort and Suricata generators report a GAP, for example when the payload is inside TLS, instead of a rule that cannot fire.

Q: Will it push code or open issues on its own?
A: No. PR and issue actions need `PR: yes` or `Issue: yes` from you. That gate was added after a test run filed a real GitHub issue in unattended mode.

Q: What has not been verified yet?
A: The Snort and Suricata generators and both converters have self-tests and one end-to-end rule each, but their eval prompts have had no with-skill or baseline runs. mmt-rule-review has four reviews, all PARTIAL and all on lab traffic, not field traffic, and its eval prompts have had no runs. mmt-rule-generator has no baseline runs either, and the real PR path (push and `gh pr create`) is untested.

Q: How is it licensed?
A: Apache-2.0. Third-party rules in the examples keep their own licence: Emerging Threats Open (BSD) and the Snort 3 Community Ruleset (GPL v2).

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
FINAL CTA
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Headline: Ship rules tested on attack and benign traces
Risk reversal: Apache-2.0, open source on GitHub. Every result is a file you can re-run, and when a rule cannot be proven the report says PARTIAL and why.
Button: "Get the six skills"
Secondary: "Browse the rule catalog"
```

```
RULE CATALOG PAGE COPY

Headline: Rule catalog
Intro: Every rule written, converted or reviewed in an example run of these skills: what it detects, tagged by attack type, public references on the attack, its status, the rule file and how to install, deploy and test it on your own traffic. Download a rule, or copy a prompt that has your agent install and test it.
Run files button: "Run files" (opens the rule's run folder in examples/ on GitHub; without a rule, the examples/ folder); next to it: Test traces, full run reports, logs and provenance are in each run's folder on GitHub.
Attack-type tags: each rule carries curated tags from data/attack-references.json (for example XXE, C2, Brute force, Reconnaissance), shown as chips on cards and in the panel, with an "Attack type" filter group; search also matches each tag's aliases (for example "command and control", "recon", "kev").
Empty-state request: No rule for this attack yet? "Request one" (opens an email to luong.nguyen@montimage.eu).
Search placeholder: Search by name, id, CVE, protocol or attribute
Empty state: No rule matches these filters. Clear the search or pick another engine.
Evidence & references (detail panel, Overview tab): public references about the attack the rule detects, from data/attack-references.json (advisories, CVE, CERT and CISA KEV entries first, then research and news, then MITRE ATT&CK and rule docs), followed by the run report's other sources. A note above the list states what the references do and do not show, for example that CISA lists CVE-2026-20320 as known exploited while Cisco has no direct evidence of exploitation.
Status explainer: COMPLETE means every check of the example run passed. PARTIAL means the run delivered a rule but a check could not be proven; the rule's known limits say what is missing. WONT_FIX means a review found no fix it could prove and left the rule unchanged.
Reviewed rules (mmt-rule-review runs):
  Role: badge "Reviewed" on cards and in the Origin filter ("Reviewed existing rule" as the role label); a generated rule carries no badge. A reviewed card's badge says what the rule is a review of: "Reviewed fix of an upstream rule" (or "a fork rule" / "a generated rule"), or "Review of an upstream rule, unchanged" when the status is WONT_FIX.
  Review note (detail panel): "Fixed version of Montimage's upstream mmt-security rule <id>, written by mmt-rule-review. It keeps the same property_id and file name, so it replaces the original." — or for WONT_FIX: "mmt-rule-review reviewed Montimage's upstream mmt-security rule <id> and left it unchanged: this is the original rule." ("the mmt-security fork's rule" / "this catalog's generated rule" for the other origins.)
  Status note: a review's PARTIAL is about the fix, not about a new rule — "PARTIAL: the review delivered a fixed rule, but on at least one trace it detects less than the original, still raises a false alert, or was not measured. See the known limits." The WONT_FIX status note reads "WONT_FIX: the review found no fix it could prove and left the rule unchanged."
  Use it steps: no free-id check and no add_check.sh step — the step is "Keep a copy of the rule <id> your checkout has, then download this one over it." (same property_id and file name; two rules with one id must not be loaded together). The replay step adds "Use the traffic that raised the false alerts as the benign pcap." for a false-positive review or "Use the attack traffic the original rule missed as the attack pcap." for a false-negative one, then "Run the check/ regression suite." instead of "Register it".
  Agent prompt: "This rule is a reviewed version of the rule with property_id <id> that my checkout already has, with the same file name. Copy rules/<file> to rules/<file>.orig, then download the rule file over rules/<file>. Do not renumber it, and do not keep two rules with this id." — then lint and test with test_rule.sh, then "Run scripts/regression.sh. A check that expects the old alerts of rule <id> will fail: list those checks, and report any failure that names another rule id as a regression. Do not rewrite an expect file unless I ask."
Use it tab: "Prerequisites" (install the engine or the MMT stack from its official source, prepare the environment that compiles or loads the rule, install the skills from the public repo, "see Install"), then "Install, test and deploy the rule". Test traces are the user's own (/path/to/attack.pcap, /path/to/benign.pcap). Test step note: No suitable trace? Use the example run's traces: "Run files" (the run folder on GitHub).
Agent prompt intro: Paste this into your agent (Claude Code, or any agent on a machine with the skills installed). It downloads only the rule file, lints it, installs it and tests it on pcaps you provide, and stops before any commit unless you reply PR: yes.
```

```
OPTIMIZATION NOTES

A/B Test Ideas:
• Headline: "Detection rules proven on attack and benign traces" vs "A rule that only compiles is a draft"
• Primary CTA: "Get the six skills" vs "Browse the rule catalog" as the hero's primary button
• Trust bar: the 33/36 eval number vs the Snort/MMT "4 = 4, 0 = 0" parity line

Conversion Tips:
• When the eval prompts of the four 1.0.0 skills have run, add their numbers next to the mmt-rule-generator table.
```

```
COMPANION PAGES
Footer links: Privacy Policy · Changelog · Docs
Skipped: Terms of Use — open-source tool with no accounts, plans or trial; Apache-2.0 governs use
```

```
PRIVACY POLICY
Product/Service: SecRuleGen website (this site)
Effective date: [proof needed — effective date]

Summary: This site is a set of static pages. The pages contain no analytics, tracking or advertising scripts, set no cookies and load no third-party resources; fonts are bundled with the site. The server that hosts the pages may log requests: [proof needed — hosting provider and what it logs].

1. Information we collect: The pages ask for nothing and send nothing. Copy buttons write text to your clipboard in your browser only. [proof needed — what the hosting provider records for each request, such as IP address and user agent]
2. How we use it: [proof needed — purpose of any hosting logs]
3. Cookies and analytics: None. The pages set no cookies and run no analytics.
4. Sharing and processors: [proof needed — hosting provider]. Links to GitHub, npm and other sites take you to those sites, which have their own policies.
5. Retention: [proof needed — log retention period of the hosting provider]
6. Your choices: [proof needed — how to request access to or deletion of any logged data]
7. Children: [proof needed — minimum age, if any]
8. Changes to this policy: Changes are published on this page with a new effective date.
9. Contact: [proof needed — contact channel]
```

```
CHANGELOG
Product/Service: SecRuleGen (security-rule-generator)

Lead: What changed in each skill release, newest first. Older history is available on request.

Four new skills, 1.0.0 — [proof needed — release date]
New
• Write tested Snort 3 rules with snort-rule-generator, linted and replayed in a pinned Snort 3.7.3.0 container.
• Write tested Suricata 7 rules with suricata-rule-generator, linted and replayed in a pinned Suricata 7.0.17 container.
• Convert a Suricata rule to mmt-security with suricata-to-mmt-rule, verified by replaying both engines on the same traces.
• Convert a Snort 3 or Snort 2 rule to mmt-security with snort-to-mmt-rule, verified the same way.
Improved
• suricata-to-mmt-rule grades dsize, bsize and ports per protocol.
• All five skills live under one repository, security-rule-generator, in skills/.

mmt-rule-generator 1.6.0 — [proof needed — release date]
New
• Lab traffic comes from the cyberlab skill: attack and benign traces captured in an isolated Docker lab, with provenance.

mmt-rule-generator 1.5.1 — [proof needed — release date]
Improved
• macOS and Docker prerequisites are documented, since MMT runs only in Linux containers.

mmt-rule-generator 1.5.0 — [proof needed — release date]
Improved
• The rule id is reserved at intake, in Step 1.
• A rule that relies on a workaround is capped at PARTIAL.
• The run checks for stray files left in the repository.
```

```
DOCS: GETTING STARTED
Product/Service: SecRuleGen (security-rule-generator)

Lead: SecRuleGen's six skills run three ways: inside your coding agent as skills, from the command line, or from Python inside your own agent workflow. All three run the same SKILL.md workflow and end with the same rule, report and evidence.
Three ways to run it (#ways): one card per way — Best for / You need / Start a run / You get back — each linking to its part. Every tool that can start a process can drive the command line (JSON on stdout, exit code); Python code, LangGraph applications in particular, can call the API directly. Docker in every case.

Way 1 — As an agent skill (#skill)
Requirements: the six skills, from the public repo; Docker; an agent such as Claude Code that loads `~/.agents/skills/` or `.claude/skills/` (no such agent? use the command line or the Python API); Node.js 22.20+ (npx skills) or asm to install the skills and cyberlab.
Install: The six skills from montimage-projects/security-rule-generator — the README's npx skills / asm commands for all six, verbatim. cyberlab: npx skills / asm commands, verbatim.
Configure: Install globally (`-g` / `-s global`) or into the current project. The converters need the generators installed next to them.
First run: Start your agent inside the repository the skill works on and type `/<skill-name>`, for example `/mmt-rule-generator CVE-2021-44228`.
Commands: one line per skill, its usage string from skills/<name>/docs/README.md in the repo
Review a deployed rule: `mmt-rule-review` audits an mmt-security rule that raises false alerts or misses an attack — one sentence is enough, and a report file (`rule-feedback.schema.json`, minimal and full examples beside it) makes the review faster. Every review ends COMPLETE, PARTIAL or WONT_FIX.

Way 2 — From the command line (#cli)
Install (#cli-install): not on PyPI; git clone + `uv tool install .` (or pipx), Python 3.11+. MMT builds on Linux only: on macOS and Windows use the container image.
Run a skill (#cli-run): `secrulegen list`, `doctor`, `run … --unattended --json --model … --checkout … --work …` (README "Command line and Python API"). Models table (Anthropic, vLLM/OpenAI-compatible, Ollama); no model built in. Run modes, `secrulegen resume`. Exit codes 0 COMPLETE, 1 PARTIAL, 2 BLOCKED, 3 WONT_FIX, 4 NO_REPORT, 5 ERROR, 6 WAITING, 64 usage error. The runner's own check of a reported COMPLETE for mmt-rule-generator (docs/api.md, Checked status).
Container image (#container): build locally (no published image), run command from README; the container is the sandbox; no Docker socket → at most PARTIAL, socket = root on host.

Way 3 — Through the Python API (#python-api)
RuleAgent (#api-run): quick start, RunResult fields, `stream()` events, `on_question` callback and `resume()` (docs/api.md).
In a LangGraph workflow (#langgraph): `build_graph()` as a node of a parent StateGraph (docs/api.md example, verbatim).
From any other workflow (#other-workflows): run `secrulegen run <skill> <input> --unattended --json` as a tool, read the JSON and the exit code. Link to docs/api.md on GitHub.

Troubleshooting: none documented
Uninstall: delete the installed skill folders under `~/.agents/skills/` or `.claude/skills/`; `uv tool uninstall secrulegen` (or pipx), `docker rmi secrulegen:dev`, and the work dirs under `~/.cache/secrulegen/`.
```

```
CASE STUDY PAGE: TII-SSRC-23 (tii-ssrc-23.html)
Source: examples/2026-11-19-tii-ssrc-23/report-full.md (numbers), report.md §4 (engine findings), arXiv:2310.10661 Table III (paper baselines, macro F1). Words live in src/pages/CaseStudy.tsx.

Eyebrow: Case study · TII-SSRC-23
Headline: 62 rules for a published intrusion dataset, scored against its own labels
Lead: TII-SSRC-23 is a public network-intrusion dataset whose paper (Herzalla, Lunardi and Andreoni Lopez, arXiv:2310.10661) benchmarks machine-learning detectors on it. This run used the three rule generators to write signatures for all four of its attack categories, in mmt-security, Snort 3 and Suricata 7, then replayed all of its captures through the three engines and checked each alert against the dataset's flow labels.
Status: PARTIAL — the traffic is a published dataset, not cyberlab captures, so by the repository's rule no rule from this run is COMPLETE.
CTAs: "See the results" (#results), "Run files on GitHub"
Stats: 62 rules · 43.6M packets replayed · 951 756 labelled flows scored · 0 benign flows flagged (mmt-security, Suricata)

Sections, in order:
  What the run did — eight steps: read the paper and captures; write one rule per mechanism per engine; replay in pinned engines; score against labels; held-out replay; packet spot checks; compare with public rules; mmt-rule-review of two deployed rules (309, 313), both PARTIAL.
  Results — headline "Flow recall of 1.000 on DoS and brute force for mmt-security, with no benign flow flagged"; flow recall by category and per capture (Snort 0.998, Suricata 0.701, mmt-security 0.997 overall); benign flows flagged 284 / 0 / 0; SYN flood alert volumes 4 179 793 / 3 586 016 / 1 080.
  Against the paper — best and lowest macro F1 per task (98.79 XGBoost … 57.87 SVM; 97.31 over 8 traffic types; 93.36 over 32 subtypes); different metrics side by side, not a ranking; where rules do better, where ML does better.
  Against public rules — ET Open and Snort community findings (report-full.md §9): 11 of 12 DoS flood types score 0.
  What replaying the rules caught — seven engine findings (report.md §4).
  What the scores do not show — seven caveats: MMT host-pair credit (strict 0.008), Snort dsize:0, dataset artefacts, missed attacks, tuned thresholds, label noise, cross-firing.
  The rules — 20 attacks × three engines, each id linking to catalog.html#<slug>.
  Check it yourself — reproduction commands and links to report-full.md, report.md and the run folder.

Landing page: a card under the eval proof links here ("62 rules for a published intrusion dataset… flow recall 0.997 for mmt-security when an alert covers its host pair, with no benign flow flagged").
```
