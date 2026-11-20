# Lab traffic through cyberlab

Read this in Step 4 (first trace) and Step 6 (more variants). Every test trace of this skill comes from the `cyberlab` skill: it picks the generator, builds an isolated Docker lab, captures, verifies the traces against expectations, writes their provenance, and tears the lab down. This skill writes the request, then consumes the traces. Never build a Docker lab by hand and never write a pcap by hand (no Scapy fallback): a trace without a cyberlab sidecar fails `test_rule.sh`.

Contents: [What the rule needs](#what-the-rule-needs) · [Request a mission](#request-a-mission) · [Consume the result](#consume-the-result) · [Provenance](#provenance-in-the-report) · [Degraded cases](#degraded-cases)

## What the rule needs

| The rule depends on… | Trace cyberlab must return | Why |
|---|---|---|
| a count, window or rate (`detection_filter`), or request/response order (flowbits) | **lab capture** from a real server (required) | real servers add delays (an FTP server pauses after each failed login) and real stacks pack segments; crafted traces hide both |
| reassembly or framing (several messages per segment, pipelined requests, chunked bodies) | **lab capture** | only real packing shows whether the buffer still matches |
| a byte pattern or field in single packets | lab capture, or **crafted** when no runnable implementation exists | deterministic; timing is not real |

State this dependency in the request: cyberlab picks lab or crafted from it. A rule whose window, rate, order or framing was tested only on a crafted trace is not COMPLETE: report that part UNTESTED.

## Request a mission

Acquire cyberlab first (SKILL.md, Dependency Preflight — an `asm deps` lease, or a local checkout via `CYBERLAB_DIR`/sibling `cyberlab/` when `asm deps` is unavailable), read its `SKILL.md`, and follow it as a **calling skill**: derive every line of the brief from `$WORK/brief.md` and `$WORK/research.md`, never ask the user. `$CL` is cyberlab's `scripts/` directory (this skill's own scripts stay `$S`).

- **Lab directory:** `labs/<sid>.<short_name>/` in the rules repo (unique per rule, so labs never collide). cyberlab runs on the host; it needs only Docker.
- **One mission per server:** `attack.pcap` and `benign.pcap` against one server. Variants one generator can emit are extra traces in the same mission (cyberlab's *variant set* shape). A variant that needs another server gets its own mission in `labs/<sid>.<short_name>-<tag>/` (`<tag>`: letters, digits, `_`, `-`), registered with `register_test.sh --variant <tag>` (`integration-and-pr.md` part 1), which stores its traces as `tests/<sid>.<short_name>/<tag>-attack.pcap` / `<tag>-benign.pcap` so they never overwrite the main ones.

Write `<lab>/mission.md` and `<lab>/expect.json` before cyberlab builds anything; cyberlab's `references/mission.md` gives the format. What this skill puts in them:

| Brief line | From |
|---|---|
| Goal | the attack variant, and what the benign trace shows (same protocol, no attack) |
| Consumer | `suricata-rule-generator: test_rule.sh --attack/--benign for rule sid <sid>, suricata.sh probe <app proto>` |
| Protocol | the **cleartext** variant and port (Suricata cannot read inside TLS: HTTP on 80, FTP not FTPS) |
| Traces | each indicator of `research.md` with a count above the rule's threshold for `attack.pcap`; the protocol with both endpoints and the attack marker `max: 0` for `benign.pcap` |
| Generator need | the row of [What the rule needs](#what-the-rule-needs) |
| Destination | the lab directory; traces are copied to `tests/<sid>.<short_name>/` by `register_test.sh` (as `<tag>-<trace>.pcap` for a `-<tag>` lab) |

Example (validated, 2026-11-18): FTP brute force, rule `1000001.ftp_bruteforce` → cyberlab template `ftp-bruteforce` (ProFTPD), `attack.pcap` with `ftp.response.code == 530` `min: 5` and `ftp` `endpoints: 2`; `benign.pcap` with `ftp.response.code == 230` `min: 1`, `530` `max: 0`. Result: 110 frames with 8 real `530` replies; benign 24 frames, one `230` login; both `RESULT PASS`.

Then run cyberlab's Steps 0–6 (`$CL/cyberlab run <lab> attack`, `... benign`). Harmful PoC parts are stripped by cyberlab's safety rules; target lab hosts only.

## Consume the result

Read cyberlab's hand-off report and `<lab>/out/`:

| cyberlab `Result:` | This skill |
|---|---|
| COMPLETE | use the traces |
| PARTIAL | use them; copy its Uncertainty lines (ASSUMED values, synthetic traces) into the report |
| BLOCKED | the variant is UNTESTED with cyberlab's reason (see Degraded cases) |

Then this skill's own checks, before writing or testing the rule:

1. `$S/suricata.sh probe <lab>/out/attack.pcap <app proto>`: the parser must show the traffic (flows/tx > 0); compare with the counts in `<lab>/out/verify.json` (tshark). A parser at 0 is a feasibility finding (`feasibility.md`), not a rule bug.
2. Run `$S/test_rule.sh` with `<lab>/out/attack.pcap` and `<lab>/out/benign.pcap` (SKILL.md, Step 6). Never copy, trim or edit a trace: the sidecar's sha256 and `out/verify.json` must still match.

Commit with the rule: the lab directory's `mission.md`, `expect.json`, lab files, `out/*.provenance.json` and `out/verify.json`. Never commit `out/*.pcap` (`register_test.sh` copies them to `tests/`) or `out/*.log`. Tear down with `$CL/cyberlab down <lab>` only; `cyberlab nuke` removes other missions' labs.

## Provenance in the report

`test_rule.sh` reads `<trace>.provenance.json` next to each trace (`out/attack.pcap` → `out/attack.provenance.json`) and requires `trace` = the file name, `sha256` = the file's, `origin` in the table below. cyberlab writes the sidecar before it verifies the trace and keeps a trace that failed verify, so `test_rule.sh` also requires the trace's entry in `out/verify.json` to carry the file's `sha256` and every check `ok` (`FAIL provenance <trace>: cyberlab verify ...` names the failed check). A `tests/` copy has no `verify.json`: `register_test.sh` records `"cyberlab_verify": "pass"` in its sidecar instead, and refuses to copy a trace that failed verify.

| cyberlab `origin` | Report provenance | Cite |
|---|---|---|
| `lab capture` | `lab capture` | lab dir, `images` (server image and digest), `sha256`, `frames`, the trace's `RESULT PASS` line |
| `crafted (synthetic)` | `crafted` | `generator` (the `craft_pcap.py` command), `sha256`; `test_rule.sh` prints `NOTE crafted`: timing, rate, order and framing UNTESTED |

Calling a crafted trace a lab capture is a false claim.

## Degraded cases

| Situation | What to do | Status at most |
|---|---|---|
| Docker missing, or `suricata.sh image` fails | nothing can run; report the error | BLOCKED |
| Docker OK, `asm` missing or the cyberlab acquire fails | `test_rule.sh` without `--attack`/`--benign` (no-lab mode: rule + lint, runtime on any `--extra` public pcap) → `RESULT PARTIAL`; detection and false positives UNTESTED; Step 7 skipped | PARTIAL |
| cyberlab available, lab BLOCKED for a variant | `$CL/cyberlab craft <lab> <trace.pcap> -- <craft_pcap.py args>` for a field-level rule only, labelled crafted; window/rate/order/framing UNTESTED | PARTIAL |
| The user supplied a pcap | tell the user up front that it alone cannot make the run COMPLETE; pass it to `test_rule.sh` as `--extra` and report its alert count as user evidence (`NOTE extra`, never a PASS); derive the cyberlab mission's indicators and expectations from what the pcap shows | per the cyberlab traces |
| All checks pass on cyberlab lab captures | — | COMPLETE |

Write the reason in the report's Uncertainty (`cyberlab unavailable: <reason>`); never skip silently.
