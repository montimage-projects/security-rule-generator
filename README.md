# mmt-security, Snort and Suricata rule skills

Five agent skills that share one workflow (Steps 0–9: preflight, intake, research, design, feasibility, write, test, integrate, report, PR) and get their test traffic from the [cyberlab](https://github.com/montimage-projects/cyberlab) skill:

- **`/mmt-rule-generator`** (v1.6.0) — mmt-security XML rules (below).
- **`/snort-rule-generator`** (v1.0.0) — Snort 3 rules. Snort 3.7.3.0 runs only in a pinned, hardened Docker container; every rule is linted (`snort -T`, exact rule count), replayed on cyberlab attack and benign traces whose provenance (sha256) and cyberlab verify result are checked, and registered in the rules repo's `tests/` suite with an evidence dir (`summary.txt`, alerts, logs). `scripts/selftest.sh` proves the harness fails each bad case. Docs: `snort-rule-generator/docs/README.md`.
- **`/suricata-rule-generator`** (v1.0.0) — Suricata 7 rules. Suricata 7.0.17 runs only in a hardened Docker container from `jasonish/suricata:7.0.17` pinned by digest; every rule is linted (`suricata -T`, every rule loaded, no flowbits mismatch), replayed on cyberlab attack and benign traces whose provenance (sha256) and cyberlab verify result are checked, and registered in the rules repo's `tests/` suite with an evidence dir. `scripts/selftest.sh` proves the harness fails each bad case. Docs: `suricata-rule-generator/docs/README.md`.
- **`/suricata-to-mmt-rule`** (v1.0.0) — converts a Suricata rule into an mmt-security XML rule. `suricata_parse.py` grades every keyword MAPPED, APPROX or GAP and drafts the XML; `verify_conversion.sh` checks the cyberlab provenance (sidecar sha256 and a passing `verify.json` entry), then replays the attack and benign traces through the converted rule in mmt-security and the original rule in a pinned, hardened Suricata 7.0.17 container, and passes only when both engines alert on the attack and stay silent on the benign trace. Docs: `suricata-to-mmt-rule/docs/README.md`.
- **`/snort-to-mmt-rule`** (v1.0.0) — converts a Snort 3 rule (Snort 2 through `snort2lua`) into an mmt-security XML rule. `snort_parse.py` grades every keyword MAPPED, APPROX or GAP and drafts the XML; `verify_conversion.sh` checks the cyberlab provenance (sidecar sha256 and a passing `verify.json` entry), then replays the attack and benign traces through the converted rule in mmt-security and the original rule in Snort 3.7.3.0 (through `snort-rule-generator`'s pinned, hardened `snort.sh`), and passes only when both alert on the attack, MMT at least as often as Snort, and both stay silent on the benign trace. Docs: `snort-to-mmt-rule/docs/README.md`.

`/mmt-rule-generator` turns an attack description, CVE or MITRE ATT&CK id into a **tested** [mmt-security](https://github.com/montimage/mmt-security) XML rule: it researches the attack, checks that MMT-DPI exposes the needed protocol fields, writes the rule, compiles it with `-Werror`, tests it on attack and benign pcaps (from the repo, public sources, or a Docker lab set up through the [cyberlab](https://github.com/montimage-projects/cyberlab) skill), registers it in mmt-security's `check/` suite and opens a PR. When MMT-DPI lacks a field it writes a request for the MMT-DPI maintainers instead.

This repository holds the skills plus everything used to test them: eval prompts, run transcripts, generated rules, reports, grading, benchmarks, evidence and every generated trace file.

## Layout

| Path | Contents |
|---|---|
| `mmt-rule-generator/` | **The skill.** Copy this directory into `<mmt-security>/skills/` (or `~/.agents/skills/`). Entry point `SKILL.md`; human docs in `docs/README.md`. |
| `mmt-rule-generator/scripts/` | `test_rule.sh` (isolated `-Werror` compile, generated-C lint, runtime, attack/benign alert checks), `dpi_lookup.py`, `probe_attrs.sh`, `add_check.sh`, `regression.sh`, `fetch_intel.py`, `next_rule_id.sh` |
| `mmt-rule-generator/references/` | rule syntax & patterns, research/evidence sources, the cyberlab mission request, DPI gap process + known MMT-DPI limitations, integration/PR, report template |
| `mmt-rule-generator/evals/evals.json` | the 8 eval prompts with assertions |
| `mmt-rule-generator-workspace/iteration-N/` | per-iteration runs: `eval-*/with_skill/run-1/{outputs/,transcript.jsonl,grading.json,timing.json}`, `benchmark.{json,md}`; `iteration-3/` and `iteration-5/` also have `review.html` (open it in a browser) |
| `mmt-rule-generator-workspace/evidence/` | independent evidence: real lab captures (`real-lab/`), Log4Shell variant pcap, h2c verification pcap, comparison scripts, the adversarial review |
| `mmt-rule-generator-workspace/.asm-improver/` | skill-standard closing check (`report.md`, asm eval iterations) |
| `mmt-rule-generator-workspace/grade.py`, `ground_truth.json` | the grader and the ground truth it uses |
| `snort-rule-generator/` | **The Snort skill.** Copy this directory into `~/.agents/skills/` and run it inside a rules repo (`rules/`, `tests/`, `labs/`). Entry point `SKILL.md`; human docs in `docs/README.md`. |
| `snort-rule-generator/scripts/` | `snort.sh` (the only Docker entry point: image, info, lint, replay, count, probe, buffers, module, next-sid), `test_rule.sh`, `register_test.sh`, `regression.sh`, `selftest.sh`, `fetch_intel.py` |
| `snort-rule-generator/assets/snort.Dockerfile` | pinned Snort image (alpine 3.22 digest, snort 3.7.3.0-r0, daq 3.0.19-r0) |
| `snort-rule-generator-workspace/.asm-improver/` | skill-standard closing check of the Snort skill (`report.md`) |
| `suricata-rule-generator/` | **The Suricata skill.** Copy this directory into `~/.agents/skills/` and run it inside a rules repo (`rules/`, `tests/`, `labs/`). Entry point `SKILL.md`; human docs in `docs/README.md`. |
| `suricata-rule-generator/scripts/` | `suricata.sh` (the only Docker entry point: image, info, lint, replay, count, probe, keywords, next-sid), `test_rule.sh`, `register_test.sh`, `regression.sh`, `selftest.sh`, `fetch_intel.py` |
| `suricata-rule-generator-workspace/.asm-improver/` | skill-standard closing check of the Suricata skill (`report.md`) |
| `suricata-to-mmt-rule/` | **The Suricata → mmt-security converter.** Needs `mmt-rule-generator` next to it (or `MRG=`) and the cyberlab skill. Entry point `SKILL.md`; human docs in `docs/README.md`. |
| `suricata-to-mmt-rule/scripts/` | `suricata_parse.py` (per-keyword mapping as JSON, or a draft XML), `verify_conversion.sh` (provenance gate, mmt-security and Suricata replay, equivalence), `selftest.sh` (host-only, no Docker) |
| `suricata-to-mmt-rule-workspace/.asm-improver/` | skill-standard closing check of the converter (`report.md`) |
| `snort-to-mmt-rule/` | **The Snort → mmt-security converter.** Needs `mmt-rule-generator` and `snort-rule-generator` next to it (or `MRG=`/`SRG=`) and the cyberlab skill. Entry point `SKILL.md`; human docs in `docs/README.md`. |
| `snort-to-mmt-rule/scripts/` | `snort_parse.py` (per-keyword mapping as JSON, or a draft XML), `to_snort3.sh` (Snort 2 → 3 with snort2lua in the pinned image), `verify_conversion.sh` (provenance gate, mmt-security and Snort replay, equivalence), `selftest.sh` (host-only, no Docker) |
| `snort-to-mmt-rule-workspace/.asm-improver/` | skill-standard closing check of the converter (`report.md`) |
| `experiments/` | One dated folder per rule-generator run: brief, research, report, generated rule, evidence pcap/expect, lab generator and variant pcaps. |

## How mmt-rule-generator was tested

Each eval ran a fresh, unattended Pi agent with the skill in a sandbox copy of mmt-security. For evals A–D the original repo rule was removed from the sandbox, and the generated rule's alerts were compared with the original's on all 36 `check/` pcaps.

| Iteration | Evals | Graded checks passed | Mean run time |
|---|---|---|---|
| 1 (v1.0) | A data-in-SYN, B Log4Shell, C SSH brute force, D ARP spoofing, E DPI gap (SSH-1), F Suricata (should not trigger) | 48/63 (80%) | 734 s |
| 2 (v1.1) | A–E | 51/59 (84%) | 321 s |
| 3 (v1.3) | A, B, E | 29/32 (90%) | 197 s |
| 4 (v1.3.1) | G HTTP/2 Rapid Reset, H FTP brute force (Docker labs) | 25/36 (69%) | 845 s |
| 5 (v1.4) | G, H | 33/36 (92%) | 342 s |

Generated vs original rules (alerts on the same pcaps): data-in-SYN identical on 4 pcaps; Log4Shell 1 = 1; ARP spoofing 4 = 4; SSH brute force 3 vs 4 (threshold 4 vs 3 attempts).

## Main findings

**About mmt-security / MMT-DPI**
- An unparenthesised mixed boolean expression (`a == 2 || b == 18 && c > 0`) compiles silently into wrong C; `compile_rule` exits 0 even when gcc fails. `test_rule.sh` now catches both.
- `make check` / `make _prepare` can delete `compile_rule` (relink needs `-l:libmmt_core.so`); the `check/` harness compares *all* alerts of *all* rules; `19.SQLI` already fails on a clean tree.
- Rule 77 (Log4Shell) misses the canonical `${jndi:ldap://…}` form (`evidence/log4shell_variants.pcap`: 0 alerts).
- MMT-DPI v1.10.1's `http2` dissector reports only the **first frame per TCP segment** and parses the connection preface as a frame: on a real nginx capture tshark sees 100 RST_STREAM, MMT 0. Crafted one-frame-per-segment pcaps hide this.

**About the skill (fixed during testing)**
- A test run filed a real GitHub issue in unattended mode → PR/issue actions now require `PR: yes` / `Issue: yes` from the user, checked with `grep`.
- A run escaped its sandbox via `find /` → the repo is pinned to the cwd's git top-level.
- Crafted pcaps compress timing (vsftpd waits ~1 s per failed login) → window/rate rules must be tested on real captures; every pcap is reported with its provenance.
- Docker labs failed on TLS, runtime `pip` on internal networks, and empty captures (`up --abort-on-container-exit`, immediate tcpdump stop) → `run_lab.sh` and validated lab examples.

## Not yet verified

- **suricata-rule-generator:** `selftest.sh` (39 cases) and one end-to-end rule (`experiments/2026-11-18-suricata-ftp-bruteforce/`, `RESULT PASS`) on a real cyberlab FTP lab, run by the agent that wrote the skill; the 8 prompts in `suricata-rule-generator/evals/evals.json` have not had with-skill or baseline eval runs.
- **suricata-to-mmt-rule:** one ET Open rule (sid 2010954) was converted end to end (`experiments/2026-11-18-suricata-to-mmt-et-crimscanner-ua/`, `RESULT PASS`) by the agent that wrote the skill; the 8 prompts in `suricata-to-mmt-rule/evals/evals.json` have not had with-skill or baseline eval runs, and `pcre`, relative modifiers, thresholds and flowbits were not exercised end to end.
- **snort-to-mmt-rule:** one Snort community rule (sid 1:42886) was converted end to end (`experiments/2026-11-18-snort-to-mmt-httpbrowser-ua/`, `RESULT PASS`) by the agent that wrote the skill; the whole community ruleset parses and 60 seeded drafts compile, but the 8 prompts in `snort-to-mmt-rule/evals/evals.json` have not had with-skill or baseline eval runs.
- **snort-rule-generator:** `selftest.sh` and `test_rule.sh` pass on a real cyberlab FTP brute-force lab (ProFTPD), but the 7 prompts in `snort-rule-generator/evals/evals.json` have not had with-skill or baseline eval runs.

- The v1.5.0 fixes (id reserved in Step 1, WORKAROUND caps status at PARTIAL, stray-file check) have not had a fresh eval run.
- The real PR path (push + `gh pr create`) — all evals ran without a git remote.
- No baseline (without-skill) runs; ground truth was the original rules and independent captures.
- Human review of the outputs (`review.html` feedback) has not been recorded.

## Licence

All five skills are Apache-2.0 (`mmt-rule-generator/LICENSE`, `snort-rule-generator/LICENSE`, `suricata-rule-generator/LICENSE`, `suricata-to-mmt-rule/LICENSE`, `snort-to-mmt-rule/LICENSE`).

Third-party rules used as test data keep their own licence:

- `experiments/2026-11-18-suricata-to-mmt-et-crimscanner-ua/rules/` holds an Emerging Threats Open rule (BSD) and its mmt-security conversion, with the notice in `rules/NOTICE.md` and the licence text in `rules/LICENSE-ET-Open-BSD.txt`.
- `experiments/2026-11-18-snort-to-mmt-httpbrowser-ua/rules/` holds a Snort 3 Community Ruleset rule (GPL v2), its mmt-security conversion and the sensitivity mutants derived from it, all GPL v2, with the notice in `rules/NOTICE.md` and the licence text in `rules/LICENSE-GPL-2.0.txt`.
