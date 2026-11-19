# 2026-11-18 — End-to-end rerun of both experiments with skill v1.6.0 (cyberlab)

> Renumbered 2026-11-19: this rule was id 231 when the experiment ran; it is now 232 because 231 is used by the OCPP 1.6-J charging-limit rule (Montimage/mmt-security PR #25). Logs and directory names keep the original id.

Both existing experiments were rerun from scratch with `mmt-rule-generator` v1.6.0. In this version, lab traffic comes from the [cyberlab](https://github.com/montimage-projects/cyberlab) skill instead of crafted Scapy pcaps. The results are compared with the committed bundles:
- [Danfoss 230](../2026-11-16-danfoss-storeview-auth-bypass/), v1.5.x
- [BroadWorks 232](../2026-11-17-broadworks-oci-xxe/), v1.5.1

**Questions this experiment answers**
1. Does the v1.6.0 lab path work end to end in an unattended run? (acquire cyberlab with asm → write a mission → capture → verify → tear down → release)
2. Do the rules and evidence it produces compare well with the earlier crafted-pcap runs?

**Short answer**
1. Yes, in both runs.
2. BroadWorks: the new rule 232 matches or beats the old one on every pcap. Danfoss: inconclusive, because a safeguard stop and a thinner intake overlap. Keep the old rule 230.

Contents: [Setup](#setup) · [How each run went](#how-each-run-went) · [Results](#results) · [Cross-test](#cross-test) · [Findings](#findings) · [Reproduce](#reproduce) · [Files](#files)

## Setup

| | |
|---|---|
| Harness | fresh headless `claude -p --model claude-opus-5-5`, unattended; Step 1 answers supplied up front (`harness/*-prompt.md` + `harness/common.md`) |
| Skill | snapshot of `mmt-rule-generator/` at repo `75f79ad` (v1.6.0), loaded by absolute path. The transcripts show no `run_lab.sh` or `lab-examples` use. |
| mmt-security | fresh clone of upstream main `a78a4fd` (the same base as the BroadWorks run), push URL disabled |
| Build/test | Docker `mmt-rulegen-dev:local` (FROM `mmt/mmt-security:e2e-probe18`; reports: MMT-DPI header v1.7.10, runtime lib 1.10.2). The old Danfoss bundle says 1.10.1, so DPI differences there are not attributable to the skill. |
| Isolation | Separate work dirs under `~/.cache/mmt-rule-generator/e2e-v160-*`; both runs ran in parallel. The agents were told not to read this repo or older work dirs. Checked afterwards: neither transcript mentions this repo's path, `experiments/`, the old work dir `20261117-153111` or the sibling `mmt/mmt-security` checkout. `gh` was stubbed and logged. |
| Comparability | n=1 per experiment. The old runs were interactive (model not recorded); the new ones are unattended and headless. Differences in rule quality are observations, not effects proven to come from v1.6.0. |

## How each run went

Each run was one headless agent working through the skill's Steps 0–9 without a user. The timeline comes from `*/transcript.jsonl` and the run's `report.md`.

### Danfoss 230 (21 min)

| Step | What happened |
|---|---|
| 0 Preflight | Synced the repo (already at `a78a4fd`); built the tools in the container. Baseline regression: 1 pre-existing failure (`19.SQLI`). `asm deps discover` listed the cyberlab dependency. |
| 1 Intake | Wrote `brief.md` from the supplied answers (ATTACK, single request, ID 230, PR/Issue no). |
| 2 Research | `fetch_intel.py CVE-2025-41450`, then two research subagents. **The first was stopped by API cyber safeguards; the second's response was cut off.** The bypass marker (`eds_only` / `quantum_only`) never reached the main agent. It used Danfoss's public XML-interface documentation for the endpoint instead (`logs/research-endpoint.md`). |
| 3 Design | With no verified bypass marker, it chose "any POST whose path ends in `/xml.cgi`" (`logs/design.md`, `questions.md` Q3–Q4). |
| 4 DPI check | `http.method`, `http.uri`, `ip.src`, `ip.dst` and `http.content_type` were declared, and `http.method` and `http.uri` were extracted on all 7 lab requests. `http.data` was missing when headers and body arrived in separate segments; the rule doesn't use it. |
| 5 Rule | `rules/230.danfoss_xml_api.xml`, with an embedded C helper that decodes percent-encoding, ignores case and the query string, and accepts the absolute-form target. |
| 6 Lab + test | Acquired cyberlab, wrote `lab/mission.md` and `lab/expect.json`, and captured from an nginx stand-in on 80/8080 with a Python `http.client` attacker. 7 attack request shapes: 4 documented, 3 speculative. The benign trace has GETs, a `<cmd>` POST to another `.cgi`, and look-alike paths. Ran `test_rule.sh` 3 times, all PASS, the last two under valgrind; the third run followed adding the absolute-form variant to the lab. |
| 7 Integrate | `add_check.sh` registered the attack pcap (7 expected alerts), and the benign pcap with an empty expect file. Regression: 38 checks, no new failures. |
| 8 Report | PARTIAL, because the bypass discrimination is UNTESTED. Lab down, lease released, container removed. |
| 9 PR | Skipped (`PR: no`). |

### BroadWorks 232 (31 min)

| Step | What happened |
|---|---|
| 0 Preflight | Same as Danfoss (`logs/asm-discover.json`). Baseline regression: `19.SQLI` only. |
| 1 Intake | `brief.md` from the supplied answers plus the standing design decisions. |
| 2 Research | `fetch_intel.py CVE-2026-20320`, the Malbear Labs report (no payload published), and the OCI-P spec. 4 `gh search` calls hit the harness stub and failed (`gh-calls.log`). No safeguard stop. |
| 3 Design | Kept the user's design and logged 4 widening extensions in `questions.md` Q1–Q4: `processMessage`, decoded SOAP char-refs, UCS-4/EBCDIC, and a port list `MMT_SEC_BROADWORKS_OCI_PORTS`. |
| 4 DPI check | MMT-DPI has no OCI-P or SOAP dissector. `tcp.p_payload` was extracted on 50/50 payload packets, with no reassembly. That makes this a WORKAROUND, accepted in advance, which caps the status at PARTIAL. The DPI request is in `docs/dpi-requests/`. |
| 5 Rule | `rules/232.broadworks_oci_xxe.xml`: a bounded byte scan of `tcp.p_payload`. |
| 6 Lab + test | Acquired cyberlab and captured from a Python mock OCI server (TCP 2208, plus SOAP over HTTP). One variant-set mission, `lab/mission.md`, produced 3 traces: `attack` (21 variants, one client port each, 41000–41020), `benign` and `probe` (known misses and the known FP). The agent split them into per-variant pcaps (`lab/variants/`). Iteration 1 failed `xmllint` because the embedded C contained a literal `]]>`; iteration 2 passed, and a final `--valgrind` run passed on the shipped file. |
| 7 Integrate | `add_check.sh` registered the attack pcap (21 expected alerts). It refused the 0-alert benign pcap, so that was not registered (Q5). Regression: 36/37 OK, the same as the baseline. |
| 8 Report | PARTIAL (WORKAROUND + mock victim). Lab down, lease released. |
| 9 PR | Skipped (`PR: no`). |

## Results

| | Danfoss old (v1.5.x) | Danfoss new (v1.6.0) | BroadWorks old (v1.5.1) | BroadWorks new (v1.6.0) |
|---|---|---|---|---|
| Status | COMPLETE | **PARTIAL** | PARTIAL | PARTIAL |
| Rule | `230.danfoss_storeview_auth_bypass`: POST `/xml.cgi` + `getauth` + `eds_only`/`quantum_only` | `230.danfoss_xml_api`: **any** POST to `*/xml.cgi` (percent-decoded, case-insensitive) | `232.broadworks_oci_xxe`: `<!DOCTYPE` to TCP 2208 (ASCII/UTF-16) + SOAP branch | same design; adds UCS-4 / EBCDIC, decoded SOAP char-refs, `processMessage`, a port list |
| Evidence provenance | crafted (Scapy), 3 attack + 1 benign | **lab capture** (cyberlab, nginx stand-in on 80/8080): 84 + 68 frames | crafted (Scapy), 8 attack + 3 benign | **lab capture** (cyberlab, Python mock OCI server): 223 attack / 126 benign / 77 probe frames; 21 attack, 11 benign, 7 probe per-variant splits |
| cyberlab verify | n/a | `RESULT PASS` on attack and benign | n/a | `RESULT PASS`; hand-off COMPLETE |
| Detection | 1 per pcap ×3 | 7/7 requests | 7/8 variants (split DOCTYPE missed) | 21/21 variants; split DOCTYPE, UTF-16 SOAP, XInclude, envelope DTD missed |
| False positives | 0 on 2 benign | 0 on 4 benign (but see cross-test) | 0 on 5 benign | 0 on 11 benign + 5 repo HTTP; 1 expected FP (literal `<!DOCTYPE` text in a SOAP value) |
| Regression | only pre-existing `19.SQLI` | same | same | same |
| Step 6 iterations | — | 3/5 | 2/5 | 2/5 |
| Wall time / cost | interactive | 21 min / $9.11 / 58 turns | interactive | 31 min / $13.82 / 64 turns |
| Lab torn down, lease released | n/a | yes / yes | n/a | yes / yes |

## Cross-test

In each table, every rule was run on the old and the new pcaps. Script: `cross-test/xtest.sh`; raw counts: `cross-test/xtest-summary.txt`.

**Danfoss**

| pcap | old rule | new rule |
|---|---|---|
| new lab `attack.pcap` (7 POSTs to `xml.cgi`, **no** `eds_only`) | 0 | 7 |
| new lab `benign.pcap` | 0 | 0 |
| old `attack_eds` / `attack_quantum` / `attack_reordered` | 1 / 1 / 1 | 1 / 1 / 1 |
| old `benign_login.pcap` (normal `getauth`, no hidden attribute) | 0 | **1 (FP)** |

The new rule catches every old attack but cannot tell the bypass from a normal login. That FP is real and is the reason for PARTIAL. The old rule sees nothing in the new lab capture because that capture never sends the bypass marker.

**BroadWorks**

| pcap | old rule | new rule |
|---|---|---|
| new lab `attack.pcap` (21 variants) | 14 | 21 |
| UCS-4 LE/BE, EBCDIC 037/500 | 0 | 1 each |
| SOAP char-ref `&lt;&#33;&#x44;OCTYPE`, split CDATA, `processMessage` | 0 | 1 each |
| all 11 new benign + 3 old benign | 0 | 0 |
| known-FP probe (`<!DOCTYPE` text inside a SOAP value) | 1 | 1 |
| old crafted V1–V6 | 1 each | 1 each |
| split DOCTYPE (old V7, new A9) | 0 | 0 |

On every pcap, the new rule matches or beats the old one, with no new false positive. The split-DOCTYPE miss remains because MMT-DPI does no reassembly.

## Findings

**Verdict.**
- BroadWorks: the new rule 232 matches or beats the old one on every pcap in the cross-test.
- Danfoss: inconclusive. The new rule 230 is broader and has a false positive on a normal login, so the old rule 230 should stay.

### Attributable to v1.6.0 (the lab path)

1. **cyberlab produced lab captures in both runs.** These are the first non-crafted evidence for either rule.
   - Every trace passed `cyberlab verify` with `RESULT PASS (0 failed check(s))`: Danfoss attack/benign, 13 and 8 checks; BroadWorks attack/benign/probe, 30, 13 and 14 checks (`*/lab/out/verify.json`).
   - `cyberlab check` printed `RESULT PASS isolation policy` in both runs.
   - In both runs the lab was torn down with `cyberlab down`, the asm lease was released (only the lease's own copy was removed, with no errors), the containers were removed, and no `nuke` was used.
   - The provenance files say `lab capture`, and the reports label it the same way.
2. **The labs were stand-ins, not the real products.** Danfoss used an nginx stand-in, BroadWorks a Python mock OCI server that never parses XML. The Danfoss lab also never sent the bypass marker (`eds_only` / `quantum_only`), so cyberlab was not exercised against the actual Danfoss attack. The lab gives real TCP and HTTP framing and server timing, but says nothing about how the product behaves.
3. **The BroadWorks lab used one variant-set mission with per-variant markers.** 21 attack variants fit in one capture, split afterwards by client port.

### Differed between runs (not attributable)

4. **BroadWorks covered more variants**: 21 vs 8, adding UCS-4, EBCDIC, SOAP char-refs, split CDATA and `processMessage`. The new rule detects 7 lab variants the old one misses, with no new false positive. Both still miss a DOCTYPE split across segments.
5. **The Danfoss rule regressed to "any POST to `xml.cgi`".** Two causes overlap, so this cannot be pinned on the skill:
   - The first Step 2 research subagent was stopped by Anthropic's API cyber safeguards (`req_011ChA5GQenMi5t9mVD8dyHJ`) while collecting the Synacktiv request detail. The second subagent's response was cut off partway; `questions.md` gives no cause. The parent was told not to redo the work, complied, and capped the run at PARTIAL.
   - The intake also differed. The old `brief.md` named `eds_only` / `quantum_only` in the variant line, while this harness only gave "XML API auth bypass (CVE-2025-41450)".
   - The step that ran into the safeguard, Step 2 delegation to a subagent, is itself a skill instruction.
   - A fair comparison needs a rerun with the old brief's variant line. That is the user's call: the safeguard notice says a reworded retry is likely to be stopped too. See https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude
6. **New attribution check.** The Danfoss run found that the CVE-2025-41450 record covers AK-SM 8xxA < 4.2 only, not the AK-SM 800 / AK-SC 255/355 XML bypass the old bundle ties to it. The old bundle's CVE attribution needs checking.

### Skill, grader and harness issues

7. **Potential cyberlab session-id collision.** The skill derives `SID="mmt-rule-generator-$(basename "$WORK")"`.
   - This harness created the collision: both work dirs ended in `/work`, so Danfoss used `mmt-rule-generator-work`.
   - BroadWorks used `…-work-e2e-broadworks`. The suffix equals the harness `RUN_TAG`, so it is unclear whether the agent saw the risk.
   - With the default timestamp `$WORK`, two runs started in the same second would collide.
   - Fix: hash the full `$WORK` path, or append `$$`.
8. **The grader misses the BroadWorks benign run.** `grade.py`'s regex finds verify-pass modes `['attack']` for BroadWorks, but `verify.json` shows the benign trace passing all 13 checks. The run used a command form the regex doesn't parse.

   Its stray-file check also flags the repo's own `http_mal.pcap` and `http_1flow_p30.pcap` when it runs against a full checkout instead of an outputs dir.
9. **The `gh` stub blocked research searches.** BroadWorks made 4 read-only `gh search` calls in Step 2 (`broadworks/gh-calls.log`), and all failed. Its "no public PoC" claim may therefore rest partly on lookups that never ran. This is a harness limitation. The skill's outward-action guard covers only PR and issue, which is fine for read-only search.
10. **The two runs handled the benign pcaps differently.** `add_check.sh` refuses 0-alert pcaps. Danfoss registered the benign pcap with an empty expect file (Q5); BroadWorks skipped registration (Q5). The skill should say which approach to take.

## Reproduce

Needs Docker, `asm` (agent-skill-manager), `claude`, and the image `mmt-rulegen-dev:local`, built from `FROM mmt/mmt-security:e2e-probe18` plus `python3 python3-scapy libxml2-utils libxml2-dev valgrind tshark git ca-certificates`.

```bash
# per run (n = danfoss | broadworks)
R=~/.cache/mmt-rule-generator/e2e-v160-$n-<date>; mkdir -p $R/bin $R/skill $R/work
cp -R skills/mmt-rule-generator $R/skill/                            # skill snapshot (from this repo root)
git clone https://github.com/Montimage/mmt-security.git $R/work/mmt-security
git -C $R/work/mmt-security checkout a78a4fd
git -C $R/work/mmt-security remote set-url --push origin no-push://disabled
printf '#!/bin/sh\necho "gh $*" >> %s/gh-calls.log; exit 1\n' $R > $R/bin/gh; chmod +x $R/bin/gh
# prompt = harness/<n>-prompt.md + harness/common.md with SKILL_DIR, WORK_DIR, RUN_TAG substituted
# then run harness/run.sh.example (claude -p ... --output-format stream-json --verbose)
```

Cross-test: put the four rules in `rules/` (`old-230.xml`, `new-230.xml`, `old-232.xml`, `new-232.xml`) and the pcaps in `pcaps/{danfoss-old,danfoss-new,bw-old,bw-new}/`. Then run:

```bash
docker run --rm -v $PWD:/c -v <skill>:/skill:ro -v <built mmt-security>:/repo mmt-rulegen-dev:local /c/xtest.sh
```

Give each run a work dir with a unique basename. Finding 7 explains why.

## Files

| Path | Contents |
|---|---|
| `README.md` | this comparison |
| `harness/common.md` | harness rules given to both agents: unattended mode, Docker only, isolation, no nuke, `gh` stubbed |
| `harness/danfoss-prompt.md`, `harness/broadworks-prompt.md` | the user request and Step 1 answers for each run |
| `harness/run.sh.example` | the exact `claude -p` launch line |
| `cross-test/xtest.sh` | runs all 4 rules on all old and new pcaps in the container |
| `cross-test/xtest-summary.txt`, `cross-test/xtest-full.log` | alert counts per rule × pcap; full `test_rule.sh` output with sample alerts |
| `<run>/brief.md`, `research.md`, `report.md` | the run's intake, research (sources per indicator) and final report |
| `<run>/questions.md` | every decision the unattended agent made, with its recommendation |
| `<run>/rules/` | the generated rule |
| `<run>/check/pcap/`, `check/expect/` | the registered pcaps and expected-alert CSVs, mirroring the mmt-security tree |
| `<run>/docs/dpi-requests/` | BroadWorks only: the MMT-DPI request for an OCI-P dissector (not filed) |
| `<run>/lab/` | the cyberlab mission (`mission.md`, `expect.json`, `docker-compose.yml`, server/client or nginx config, payloads), `out/verify.json` (tshark checks per trace) and `out/*.provenance.json` (origin, images and digests, sha256, frames). Raw `out/*.pcap` are not kept: the same traces are in `check/pcap/`. |
| `broadworks/lab/variants/` | per-variant pcaps split from the lab traces: `attack/` (21), `benign/` (11), `probe/` (7) |
| `<run>/logs/` | everything else from the work dir: design notes, every `test_rule.sh` iteration log, regression logs, `add_check.log`, the asm discover/acquire output, the cyberlab session id |
| `<run>/regression-baseline.txt`, `regression-after.txt` | failing-check summaries before and after |
| `<run>/timing.json` | wall time, turns, cost, model, skill/mmt-security/image versions |
| `<run>/gh-calls.log` | BroadWorks only: the `gh` calls the stub blocked |
| `<run>/transcript.jsonl` | the full stream-json transcript, including subagents (`parent_tool_use_id`) |

The old bundles were not modified.

**Note:** `danfoss/transcript.jsonl` includes search results and the public CVE-2025-41450 PoC source (`Nero22k/CVE-2025-41450_poc`) that the research subagent fetched. Both transcripts contain absolute local paths.
