# Verification contract: traces, two engines, evidence, report

Read *Mission* in Step 4, *Checks* and *MMT image* in Step 6, *Report* in Step 8. This file extends `$MRG/references/lab-traffic.md` and `$MRG/references/final-report.md` and overrides them in one point: **traces come only from a cyberlab lab capture** — no crafted, Scapy or hand-edited pcap, even as a fallback.

Contents: [Mission](#mission) · [Checks](#checks) · [MMT image](#mmt-image) · [Evidence](#evidence) · [Report](#report)

## Mission

Write the cyberlab brief from `parse.json` and `research.md`; follow cyberlab's `SKILL.md` as a calling skill (no questions to the user).

| Brief line | From |
|---|---|
| Lab directory | `check/lab/<id>.<short_name>/` in the mmt-security checkout (on macOS the `$WORK/mmt-security` clone, so the MMT container sees it) |
| Goal | "attack/benign pair for Snort sid `<sid>`: <what each content must match>" |
| Consumer | `snort-to-mmt-rule: verify_conversion.sh replays both traces in Snort 3 (original) and mmt-security (rule <id>)` |
| Protocol | the cleartext protocol and port of the rule header; any-port rules use the template's port |
| Traces | `attack.pcap`: every content positive, one request per `nocase`/variant; `benign.pcap`: the same protocol and server, a near miss for each content (other method, case or byte missing, content in another buffer), no full match |
| Generator | `lab` — two real engines replay the traces, so framing and handshakes must be real |

Expectations (`expect.json`): one tshark filter per content with `min` in the attack trace; in the benign trace the protocol with `endpoints: 2`, each near miss with `min: 1`, and the full match with `max: 0`. Use the closest template (`http-payloads` for HTTP: edit `payloads/attack.jsonl` and `payloads/benign.jsonl`). Then cyberlab Steps 4–6: `check`, `run <lab> attack`, `run <lab> benign`, `verify`, `down <lab>`. Never use `cyberlab nuke`.

cyberlab BLOCKED, or `RESULT FAIL` after 3 attempts → detection UNTESTED, status at most PARTIAL; the rule is still compiled and its checks still run.

## Checks

`scripts/verify_conversion.sh` runs these in order and prints one line each:

| Check | Pass condition | On failure |
|---|---|---|
| `provenance` | `<trace>.provenance.json` next to each pcap, `trace` = basename, `sha256` = the pcap's, `origin` = `lab capture`; and cyberlab's `verify.json` next to it holds an entry for the trace with the same `sha256` and every check `ok` (cyberlab writes the sidecar before it verifies, and keeps a trace that failed verify) | sha256/trace mismatch, crafted origin, bad JSON, or a missing, stale or failed `verify.json` entry → FAIL, stop before Docker (exit 2); missing sidecar → NOTE, result at most PARTIAL (exit 3) |
| `todo` | no `TODO:` marker left in the converted rule | resolve it (Step 5) |
| `cap` | `snort_parse.py` re-run on the original rule (same `--var`, `--snort3`): status cap COMPLETE | NOTE, result at most PARTIAL |
| `mmt-compile` … `mmt-benign` | `$MRG/scripts/test_rule.sh`: `-Werror` compile, generated-C lint, `rule_info`, runtime exit 0, attack ≥ N alerts, benign 0 | fix the rule |
| `snort-lint` | `$SRG/scripts/snort.sh lint`: the original rule loads in Snort 3 (`snort -T --warn-rules`, text-rule count = baseline + 1) | the rule is Snort 2 or broken: `to_snort3.sh`, or ask for a corrected rule |
| `snort-runtime` | `snort.sh replay`: exit 0, packets analyzed, no DAQ error, per trace | a broken pcap: regenerate it with cyberlab |
| `snort-attack` | ≥ N alerts with gid 1 and the sid (`snort.sh count`) | fix the trace or the variables, not the conversion |
| `snort-benign` | 0 alerts with the sid | the benign trace is wrong: fix the mission |
| `equiv` | MMT ≥ N and Snort ≥ N on the attack, MMT ≥ Snort there (MMT alerts per packet, so fewer MMT alerts means a missed match), both 0 on the benign; N = `--min-alerts`, the number of attack variants | the conversion diverges: see `snort-mapping.md` → *Expected divergence* |

Snort runs only through `$SRG/scripts/snort.sh`: the pinned image `snort-rule-generator/snort:3.7.3.0` (built from `$SRG/assets/snort.Dockerfile`; `SNORT_IMAGE` overrides it and is reported), one container per run with `--network none --cap-drop ALL --security-opt no-new-privileges --read-only --user <uid>`, inputs read-only, `-k none -s 65535`, a 64-event queue. The script replays a copy of the rule in which every `$VAR` of the header is replaced by its `--var` value, or by `any` when unbound — the same assumption `snort_parse.py` makes; pass both scripts the same `--var` list. The MMT container runs with `--network none --cap-drop ALL --security-opt no-new-privileges --read-only`, your uid and an exec tmpfs `/tmp`.

`$S/to_snort3.sh --in <snort2.rules> --out <snort3.rules>` runs `snort2lua` in the same image and hardening; it prints `PASS to_snort3 <n> rule(s)` and every line snort2lua commented out or flagged. Review those lines: a dropped option is a GAP.

`--gate-only` runs only the provenance check and ends `RESULT GATE-PASS`, never `RESULT PASS`: use it in Step 4 right after cyberlab hands off.

## MMT image

`verify_conversion.sh` needs `MMT_IMAGE` unless it already runs in a Linux container with `/opt/mmt/dpi`. Build one once:

```dockerfile
FROM mmt/mmt-security:<tag>
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends python3 libxml2-utils libxml2-dev valgrind tshark git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
```

```bash
docker build -t mmt-rulegen-dev:local - < Dockerfile.mmt && export MMT_IMAGE=mmt-rulegen-dev:local
```

`mmt-rulegen-dev:local` is the image tag the run expects to work. The scripts run the checkout's **own** `compile_rule`, `mmt_sec_standalone` and `rule_info`, never the image's — so a stale committed or prebuilt binary in the checkout shadows the image's tools and can crash on every pcap (ABI-mismatched with its `libmmt_core`), looking like a rule bug. Build (or rebuild) the mmt-security tools in the clone inside that image before `verify_conversion.sh` runs (`$MRG/SKILL.md` Step 0): the script mounts the checkout read-only, so the rebuild must already have happened. `test_rule.sh` sanity-checks the engine on a stock pcap first and stops as an environment error when it crashes.

## Evidence

`--evidence $WORK/evidence.txt` writes the SHA256 of the original rule, the converted rule and both pcaps, then every check line and the `RESULT`. Keep with the rule: the evidence file, `<lab>/mission.md`, `expect.json`, the payload files, `out/*.provenance.json` and `out/verify.json`. Never commit `out/*.log`; copy pcaps only to `check/pcap/` (Step 7) or an experiment bundle, together with their sidecars, never renamed (the gate compares `trace` with the basename). An experiment bundle also keeps the lab's `verify.json` next to the pcaps, so `verify_conversion.sh` can be re-run on the bundle.

## Report

`$MRG/references/final-report.md` with these changes:

- First line: `# Rule <id> — converted from Snort sid <gid>:<sid>: <COMPLETE | PARTIAL | BLOCKED>`.
- After the one-sentence summary, **Original rule**: the Snort rule verbatim in a code block, with rev and source (ruleset and version, file, or user), and the `to_snort3.sh` output when the input was Snort 2.
- **Mapping**: the `parse.json` table (keyword, value, verdict, MMT target, cap) plus each TODO and how Step 5 resolved it; ASSUMED variables.
- **Checks**: the rows of `final-report.md` plus `provenance` (lab, frames, sha256 prefix), `snort-lint`, `snort-attack`, `snort-benign` and `equiv` with the `verify_conversion.sh` command.
- **Engines**: a two-row table, attack and benign, with MMT and Snort alert counts.
- **How the attack works and how the rule detects it**: the seven parts of `references/attack-signal.md` (from `$WORK/attack-signal.md`), with the original rule's `reference:` links among the sources and its CVE and ATT&CK ids (or those found in Step 2, or `none found — searched: …`) under **References.**
- **Uncertainty**: every APPROX row and applicable divergence; anything UNTESTED.
- Status: COMPLETE only when `verify_conversion.sh` printed `RESULT PASS`, every row is MAPPED or APPROX cap none, Step 7 passed, and `check_attack_signal.py` printed `RESULT PASS`. A missing sidecar, an APPROX cap PARTIAL, a dropped GAP or an UNTESTED trace → PARTIAL.
