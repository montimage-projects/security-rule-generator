# Lab traffic through cyberlab

Read this in Step 4 (first trace) and Step 6 (more variants). Every test trace of this skill comes from the `cyberlab` skill: it picks the generator, builds an isolated Docker lab, captures, verifies the traces against expectations, writes their provenance, and tears the lab down. This skill writes the request, then consumes the traces. Never build a Docker lab by hand and never write a pcap by hand (no Scapy fallback): a trace without a cyberlab sidecar fails `test_rule.sh`.

Contents: [What the rule needs](#what-the-rule-needs) · [Request a mission](#request-a-mission) · [Consume the result](#consume-the-result) · [Default benign set](#default-benign-set) · [Look-alike scenarios](#look-alike-scenarios) · [Provenance](#provenance-in-the-report) · [Degraded cases](#degraded-cases)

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
| Consumer | `snort-rule-generator: test_rule.sh --attack/--benign for rule sid <sid>, snort.sh probe <inspector>` |
| Protocol | the **cleartext** variant and port (Snort cannot read inside TLS: HTTP on 80, FTP not FTPS) |
| Traces | each indicator of `research.md` with a count above the rule's threshold for `attack.pcap`; the protocol with both endpoints and the attack marker `max: 0` for `benign.pcap` |
| Generator need | the row of [What the rule needs](#what-the-rule-needs) |
| Destination | the lab directory; traces are copied to `tests/<sid>.<short_name>/` by `register_test.sh` (as `<tag>-<trace>.pcap` for a `-<tag>` lab) |

Example (validated, 2026-11-18): FTP brute force, rule `1000001.ftp_bruteforce` → cyberlab template `ftp-bruteforce` (ProFTPD), `attack.pcap` with `ftp.response.code == 530` `min: 5` and `ftp` `endpoints: 2`; `benign.pcap` with `ftp.response.code == 230` `min: 1`, `530` `max: 0`. Result: 110 frames with 8 real `530` replies; benign 24 frames, one `230` login; both `RESULT PASS`.

**Real-tool labs available.** cyberlab ships pinned, reviewed real-tool missions for several named attack tools, discoverable with `$CL/cyberlab templates` and catalogued in cyberlab's `references/mission.md` (*Real-tool labs*) and `references/lab-authoring.md` (Templates): `sfuzz` (Simple-Fuzzer `-T` TCP / `-U` UDP network fuzzing — modes `attack-tcp`, `attack-udp`, `benign`), `saddam-ssdp` (Saddam SSDP reflection/amplification — `attack`, `benign`), `thc-ssl-dos` (THC-SSL-DOS TLS-renegotiation flood against a TLS 1.2 server — `attack`, `benign`) and `mirai-telnet` (Mirai's documented scanner and telnet brute-force wire behaviour, a clean-room reimplementation, not the bot — `scan`, `bruteforce`, `benign`). Request one exactly as above: name the template in `mission.md` and pick the mode your rule's indicator needs. The THC-SSL-DOS lab exposes only cleartext TLS record-header and handshake markers (Snort cannot read inside TLS); the SSDP lab carries UDP/1900 reflection markers, and the Mirai lab TCP/telnet (23, 2323) and ARP, never TLS payload.

Then run cyberlab's Steps 0–6 (`$CL/cyberlab run <lab> attack`, `... benign`). Harmful PoC parts are stripped by cyberlab's safety rules; target lab hosts only.

## Consume the result

Read cyberlab's hand-off report and `<lab>/out/`:

| cyberlab `Result:` | This skill |
|---|---|
| COMPLETE | use the traces |
| PARTIAL | use them; copy its Uncertainty lines (ASSUMED values, synthetic traces) into the report |
| BLOCKED | the variant is UNTESTED with cyberlab's reason (see Degraded cases) |

Then this skill's own checks, before writing or testing the rule:

1. `$S/snort.sh probe <lab>/out/attack.pcap <inspector>`: the inspector must show the traffic; compare with the counts in `<lab>/out/verify.json` (tshark). An inspector at 0 is a feasibility finding (`feasibility.md`), not a rule bug.
2. Run `$S/test_rule.sh` with `<lab>/out/attack.pcap` and `<lab>/out/benign.pcap` (SKILL.md, Step 6). Never copy, trim or edit a trace: the sidecar's sha256 and `out/verify.json` must still match.

Commit with the rule: the lab directory's `mission.md`, `expect.json`, lab files, `out/*.provenance.json` and `out/verify.json`. Never commit `out/*.pcap` (`register_test.sh` copies them to `tests/`) or `out/*.log`. Tear down with `$CL/cyberlab down <lab>` only; `cyberlab nuke` removes other missions' labs.

## Default benign set

Every attack mission also takes cyberlab's **default benign set**: the traces of the shared `benign-noise` lab, one per scenario, each a benign behaviour that real networks carry and tidy benign traces miss (montimage-projects/cyberlab#53). A rule that is silent on its own `benign.pcap` can still alert on them. They are extra false-positive evidence and never replace the mission's own `benign.pcap` (`research-and-evidence.md`).

**One shared lab, built once.** `benign-noise` is its own cyberlab mission (cyberlab's *Benign scenario library (shared)* shape), not part of the rule's mission, and every rule reuses it: `labs/benign-noise/` in the rules repo. Reference each trace in place, never copy it into the rule's lab: `test_rule.sh` checks it against its own sidecar and `out/verify.json`.

```bash
$CL/cyberlab new "$R/labs/benign-noise" --from benign-noise   # only when the lab does not exist yet (new refuses an existing lab)
$CL/cyberlab run "$R/labs/benign-noise" <scenario>             # once per scenario below -> out/<scenario>.pcap
```

Run a scenario again only when its `out/<scenario>.pcap` is missing or its sha256 no longer matches its `out/verify.json` entry (the pcaps are never committed). Commit the lab once like any other: `mission.md`, `expect.json`, lab files, `out/*.provenance.json` and `out/verify.json`.

**Which scenarios gate.** Decide from the rule's class (its ATT&CK technique and the signal in `$WORK/attack-signal.md`) **before** the first test run, and record each scenario as attached or excluded, with the row that excludes it, under `## Benign scenarios` in `research.md`. Never exclude a scenario after seeing it alert: an alert on an attached scenario is a false positive to fix in the rule, like one on `benign.pcap`.

| Scenario (`out/<scenario>.pcap`) | Benign behaviour it shows | Never attached to rules on |
|---|---|---|
| `win-keepalive` | idle HTTP connections kept open by Windows-style 1-byte TCP keep-alive probes | HTTP keep-alive, slow HTTP, slowloris |
| `tls-retry-reset` | HTTPS connects retried and answered by TCP resets | reset bursts, port scans (T1046), RST floods, connection failures |
| `browser-cdn-burst` | a browser opening parallel connections to one web/CDN server | HTTP floods, connection rates |
| `dns` | ordinary DNS lookups | DNS |
| `rdp` | RDP sessions from outside the home network | RDP |
| `smb` | SMB negotiate and IPC$ sessions | SMB |
| `internet-scan` | background internet scanning of the lab's addresses | scans, T1046, port sweeps |

Attached = every scenario whose row does not name the rule's class. Each attached trace goes to `$S/test_rule.sh` as one more `--benign`: 0 alerts, like `benign.pcap`, and its sidecar and `out/verify.json` entry are checked the same way. The scenario addresses are pinned (HOME_NET `198.51.100.160/28`, internet sources in `198.51.100.176/28`). `snort.sh` keeps the stock `HOME_NET = 'any'` and has no override, so a rule that uses `$HOME_NET` or `$EXTERNAL_NET` matches the scenario hosts on both sides: say so next to those rows under *Results per trace*. An excluded scenario may still be passed as `--extra`: `test_rule.sh` prints its alert count as `NOTE extra` and it never gates. Report that count under *Results per trace*.

**In the regression suite.** After the rule's own lab, register the scenarios with `register_test.sh` (`integration-and-pr.md` part 1), one `--benign` per attached scenario:

```bash
$S/register_test.sh --repo "$R" --sid <sid> --name <sid>.<short_name> --lab "$R/labs/benign-noise" --variant noise \
  --benign <attached scenario>.pcap ...
```

Each attached scenario must give 0 alerts and is stored as `tests/<sid>.<short_name>/noise-<scenario>.pcap`; the excluded ones are copied too and recorded in `expect.json` with their counts, unchecked, so `regression.sh` replays every scenario (montimage-projects/security-rule-generator#109).

**Lab traffic only.** The scenario traces are lab captures. Never tune a rule, a scenario or its knobs on the US26 or CIC-IDS2018 evaluation captures; a re-run against them is reported as post-hoc.

In the report, under *Results per trace* (never as a Checks row), each scenario trace gets its own provenance row (`lab capture`, `labs/benign-noise/`, sha256, frames, its `RESULT PASS` line) and its alert count, marked attached or excluded.

## Look-alike scenarios

The default benign set holds noise that tidy lab traces lack, but it cannot show a heuristic's base rate. In US26 batch 3 the fast-flux DNS rules and a rule on TLS without SNI passed every lab gate, then flagged 0.2–10% of the CSE-CIC-IDS2018 benign flows: CDN answers and RDP over TLS (montimage-projects/security-rule-generator#131). cyberlab's `benign-noise` lab therefore adds look-alike scenarios (montimage-projects/cyberlab#77): `dns-cdn`, `rdp-tls`, `tls-nosni` and `http-exe-download`. Each is the benign traffic a rule class is most often confused with. They belong to the default set: run them like the other scenarios (`$CL/cyberlab run <benign-noise lab> <scenario>`) and attach them to every rule as `--benign`, 0 alerts; only `rdp-tls` is excluded, for an RDP rule whose signal is any RDP session. The table below says which rules treat them differently.

**Strength and class.** Every rule's header carries a `Strength:` line (`references/attack-signal.md` → *In the rule file*):

- `signature`: a constant of the attack or tool, taken from its source;
- `heuristic`: a shape benign traffic can also have (no SNI, short TTLs, sizes, entropy);
- `threshold`: a count or rate in a window;
- `presence-only`: the use of a legitimate service or protocol, such as a cloud-storage SNI;
- `policy`: an event that is real activity whenever it fires, such as an executable over clear-text HTTP.

A rule whose signal falls in a class below adds `; class <tag>` to that line. Decide both before the first test run and record them under `## Benign scenarios` in `research.md`.

| Rule-class tag | Signal it covers | Look-alike scenarios (`out/<scenario>.pcap`) |
|---|---|---|
| `dns-heuristic` | DNS answer shape: several A records, short TTLs, rotating addresses (fast flux, DGA and tunnelling heuristics) | `dns-cdn` |
| `tls-heuristic` | TLS handshake shape with no tool constant: no SNI, a self-signed or SAN-less certificate, a default subject | `tls-nosni`, `rdp-tls` |
| `file-download-policy` | a file type delivered over clear-text HTTP or FTP (executables, scripts, macro documents) | `http-exe-download` |

What the scenarios gate, for a rule whose class tag names them:

- A `heuristic` or `threshold` rule must stay silent on them: 0 alerts. An alert is a false positive: fix the rule if the look-alike can be told apart. Otherwise keep it, pass it as `--extra`, put its alert count in the look-alike estimate and in the *Rules by strength* row; the run is at most PARTIAL.
- A `presence-only` or `policy` rule alerts on them by design (a cloud-storage SNI rule on cloud traffic, an executable-download rule on a download): pass it as `--extra`, and report the count as the rule's base rate.
- A `signature` rule keeps them as ordinary gating scenarios.
- Every `heuristic`, `threshold` and `presence-only` rule, tagged or not, gets a written **look-alike estimate**: which benign traffic of a real network matches the signal, and how often (for example "every internal resolver relaying CDN answers: thousands of flows a day"). It goes in the report's *Rules by strength* row (`references/final-report.md`).

**Missing scenario.** Before montimage-projects/cyberlab#77 lands, the `benign-noise` template may lack these modes, and a scenario run can be BLOCKED. Then write `<scenario> unavailable: <reason>` in the *Rules by strength* row and in Uncertainty: the run is at most PARTIAL. `check_attack_signal.py --require-strength` prints `RESULT PARTIAL` (exit 3) for a missing scenario, and for a heuristic or threshold rule whose row still shows alerts on one. Never tune a rule on the scenario after seeing it alert, and never on the US26 or CIC-IDS2018 evaluation captures.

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
| Docker missing, or `snort.sh image` fails | nothing can run; report the error | BLOCKED |
| Docker OK, `asm` missing or the cyberlab acquire fails | `test_rule.sh` without `--attack`/`--benign` (no-lab mode: rule + lint, runtime on any `--extra` public pcap) → `RESULT PARTIAL`; detection and false positives UNTESTED; Step 7 skipped | PARTIAL |
| cyberlab available, lab BLOCKED for a variant | `$CL/cyberlab craft <lab> <trace.pcap> -- <craft_pcap.py args>` for a field-level rule only, labelled crafted; window/rate/order/framing UNTESTED | PARTIAL |
| cyberlab available, but no `benign-noise` template (`$CL/cyberlab templates` does not list it) or a scenario run BLOCKED | Uncertainty: `benign scenarios unavailable: <reason>`; the [default benign set](#default-benign-set) check is UNTESTED for those scenarios | PARTIAL |
| The user supplied a pcap | tell the user up front that it alone cannot make the run COMPLETE; pass it to `test_rule.sh` as `--extra` and report its alert count as user evidence (`NOTE extra`, never a PASS); derive the cyberlab mission's indicators and expectations from what the pcap shows | per the cyberlab traces |
| All checks pass on cyberlab lab captures | — | COMPLETE |

Write the reason in the report's Uncertainty (`cyberlab unavailable: <reason>`); never skip silently.
