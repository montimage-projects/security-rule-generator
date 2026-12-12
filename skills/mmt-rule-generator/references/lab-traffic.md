# Lab traffic through cyberlab

Read this in Step 6 to get the generated traces for every variant (external traces found in Step 2 are tested in addition, and replace a lab trace only when cyberlab is unavailable or BLOCKED), or in Step 4 when a DPI request needs one. The `cyberlab` skill owns the lab: it picks the generator, builds an isolated Docker lab, captures, verifies the traces against expectations, and tears the lab down. This skill writes the request, then consumes the traces and their provenance. Never build a Docker lab by hand.

Contents: [What the rule needs](#what-the-rule-needs) · [Request a mission](#request-a-mission) · [Consume the result](#consume-the-result) · [Default benign set](#default-benign-set) · [Look-alike scenarios](#look-alike-scenarios) · [Provenance](#provenance-in-the-report) · [Without cyberlab](#without-cyberlab)

## What the rule needs

| The rule depends on… | Trace cyberlab must return | Why |
|---|---|---|
| a time window, rate, threshold, or request/response order | **lab capture** from a real server (required) | real servers add delays (an FTP server pauses after each failed login) and real stacks pack frames; crafted pcaps hide both |
| protocol framing (several messages per segment: HTTP/2, SCTP chunks, pipelined requests) | **lab capture** | DPI may report only the first message per segment; only real packing reveals it |
| a field value or payload pattern in single packets | lab capture, or **crafted** when no runnable implementation exists | deterministic; timing is not real |

State this dependency in the request: cyberlab picks lab or crafted from it. A rule whose window, rate, order or framing was tested only on a crafted pcap is not COMPLETE: report that part UNTESTED.

## Request a mission

Acquire cyberlab first (SKILL.md, Dependency Preflight — an `asm deps` lease, or a local checkout via `CYBERLAB_DIR`/sibling `cyberlab/` when `asm deps` is unavailable), read its `SKILL.md`, and follow it as a **calling skill**: derive every line of the brief from `$WORK/brief.md` and `$WORK/research.md`, never ask the user. `$CL` is cyberlab's `scripts/` directory (this skill's own scripts stay `$S`).

- **Lab directory:** `check/lab/<id>.<short_name>/` (unique per rule, so labs never collide). On macOS put it in the pinned checkout itself (the one mounted into the MMT container as `MMT_SEC_REPO`, never a copy or clone): cyberlab runs on the host (it needs only Docker), the `$S` scripts run in the MMT container and must see the pcaps.
- **One mission = one goal = at most two traces:** `attack.pcap` and `benign.pcap` of one variant against the same server (the shared default benign set is a separate mission: [Default benign set](#default-benign-set)). Several variants that one generator can emit go in one mission with cyberlab's *variant set* shape (`attack.pcap` holds every variant, one expectation per variant marker). Variants that need another server or tool get their own mission in `check/lab/<id>.<short_name>-<variant>/`.

Write `<lab>/mission.md` and `<lab>/expect.json` before cyberlab builds anything; cyberlab's `references/mission.md` gives the format. What this skill puts in them:

| Brief line | From |
|---|---|
| Goal | the attack variant, and what the benign trace shows (same protocol, no attack) |
| Consumer | `mmt-rule-generator: test_rule.sh --attack/--benign for rule <id>, probe_attrs.sh on <attributes>` |
| Protocol | the **cleartext** variant and port (MMT-DPI cannot see inside TLS: HTTP or h2c on 80, FTP not FTPS) |
| Traces | each indicator of `research.md` with a count above the rule's threshold for `attack.pcap`; the protocol present with both endpoints and the attack marker `max: 0` for `benign.pcap` |
| Generator need | the row of [What the rule needs](#what-the-rule-needs) |
| Destination | the lab directory; the pcaps are copied to `check/pcap/` |

Example (validated): FTP brute force, rule `<id>.ftp_bruteforce` → cyberlab template `ftp-bruteforce`, `attack.pcap` with `ftp.response.code == 530` `min: 5` and `ftp` `endpoints: 2`; `benign.pcap` with `ftp.response.code == 230` `min: 1`, `530` `max: 0`. Result: 8 real `530` replies, 111 frames; benign one `230` login, 23 frames, both `RESULT PASS`.

**Real-tool labs available.** cyberlab ships pinned, reviewed real-tool missions for several named attack tools, discoverable with `$CL/cyberlab templates` and catalogued in cyberlab's `references/mission.md` (*Real-tool labs*) and `references/lab-authoring.md` (Templates): `sfuzz` (Simple-Fuzzer `-T` TCP / `-U` UDP network fuzzing — modes `attack-tcp`, `attack-udp`, `benign`), `saddam-ssdp` (Saddam SSDP reflection/amplification — `attack`, `benign`), `thc-ssl-dos` (THC-SSL-DOS TLS-renegotiation flood against a TLS 1.2 server — `attack`, `benign`) and `mirai-telnet` (Mirai's documented scanner and telnet brute-force wire behaviour, a clean-room reimplementation, not the bot — `scan`, `bruteforce`, `benign`). Request one exactly as above: name the template in `mission.md` and pick the mode your rule's indicator needs. The THC-SSL-DOS lab exposes only cleartext TLS record-header and handshake markers (mmt-probe cannot read inside TLS); the SSDP lab carries UDP/1900 reflection markers, and the Mirai lab TCP/telnet (23, 2323) and ARP, never TLS payload.

Then run cyberlab's Steps 0–6. Harmful PoC parts (reverse shells, persistence, exfiltration) are stripped by cyberlab's safety rules; target lab hosts only.

## Consume the result

Read cyberlab's hand-off report and `<lab>/out/`:

| cyberlab `Result:` | This skill |
|---|---|
| COMPLETE | use the traces |
| PARTIAL | use them; copy its Uncertainty lines (ASSUMED values, synthetic traces) into the report |
| BLOCKED | the variant is UNTESTED with cyberlab's reason. Accept a crafted replacement only for a field-level rule, and then it is labelled crafted |

Then this skill's own checks, before writing or testing the rule:

1. `$S/probe_attrs.sh <lab>/out/attack.pcap <attributes>`: MMT-DPI must extract them **with the counts tshark shows** in `<lab>/out/verify.json`. A smaller count (tshark 100 RST_STREAM, MMT 0) means DPI misses messages: WORKAROUND/GAP (`dpi-gap.md`), not a rule bug.
2. Copy the traces to `check/pcap/<id>.<short_name>.pcap` (and `<id>.<short_name>_benign.pcap` if registered, with `add_check.sh --benign`). No other files go into `check/pcap/`, apart from the shared scenario traces of the [default benign set](#default-benign-set), which `add_check.sh --benign` copies there itself.
3. Run `$S/test_rule.sh` with them (SKILL.md, Step 6).

Commit with the rule: the lab directory's `mission.md`, `expect.json`, lab files, `out/*.provenance.json` and `out/verify.json`. Never commit `out/*.pcap` (they are in `check/pcap/`) or `out/*.log`. Tear down with `$CL/cyberlab down <lab>` only; `cyberlab nuke` removes other missions' labs.

## Default benign set

Every attack mission also takes cyberlab's **default benign set**: the traces of the shared `benign-noise` lab, one per scenario, each a benign behaviour that real networks carry and tidy benign traces miss (montimage-projects/cyberlab#53). A rule that is silent on its own `benign.pcap` can still alert on them. They are extra false-positive evidence and never replace the mission's own `benign.pcap` (`research-and-evidence.md`).

**One shared lab, built once.** `benign-noise` is its own cyberlab mission (cyberlab's *Benign scenario library (shared)* shape), not part of the rule's mission, and every rule reuses it: `check/lab/benign-noise/`, in the pinned checkout next to the rule labs (the `$S` scripts run in the MMT container and must see the pcaps). Its traces stay there: never copy them to `check/pcap/` by hand. `add_check.sh --benign` copies each registered scenario once, as `check/pcap/benign-noise.<scenario>.pcap`, shared by every rule (see *In the regression suite* below).

```bash
$CL/cyberlab new "check/lab/benign-noise" --from benign-noise   # only when the lab does not exist yet (new refuses an existing lab)
$CL/cyberlab run "check/lab/benign-noise" <scenario>             # once per scenario below -> out/<scenario>.pcap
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

Attached = every scenario whose row does not name the rule's class. Each attached trace goes to `$S/test_rule.sh` as one more `--benign` in the main run: 0 alerts, like `benign.pcap`. The scenario addresses are pinned (HOME_NET `198.51.100.160/28`, internet sources in `198.51.100.176/28`). MMT rules have no `HOME_NET` variable: a rule that tells home from external hosts reads the victim (`.162`) and workstation (`.163`) as home and the internet sources (`.177`-`.179`) as external. This skill's `test_rule.sh` has no `--extra`, so excluded scenarios stay out of the gated run. To report one, run `$S/test_rule.sh --rule rules/<id>.<short_name>.xml --id <id> --benign check/lab/benign-noise/out/<scenario>.pcap` separately and record its alert count under *Results per trace* as informational, never as a Checks row: it is outside the gate and never blocks COMPLETE.

**In the regression suite.** After the rule's own evidence pcap, register each attached scenario with `add_check.sh --benign` (`integration-and-pr.md` part 1), one run per scenario:

```bash
$S/add_check.sh --id <id> --pcap check/lab/benign-noise/out/<attached scenario>.pcap --name benign-noise.<attached scenario> --benign
```

`--benign` inverts the gate: the rule must raise 0 alerts on the trace. One alert or more fails (exit 2) and registers nothing, so an alert is never recorded as expected: it is a false positive to fix in the rule. The trace is stored once as `check/pcap/benign-noise.<scenario>.pcap` and shared by every rule, because the harness compares the alerts of every compiled rule: its expect holds the stock rules' alerts on the scenario, and the first rule's run writes it. Later rules run the same command; it verifies that the other rules' alerts did not change. A scenario re-run with other bytes stops the script; `--regen` replaces the trace and its expect and must be reported. `regression.sh` then replays every registered scenario for every rule (montimage-projects/security-rule-generator#151).

An excluded scenario is not registered with `--benign`. If the rule alerts on one that is already registered, `regression.sh` fails on it: record those alerts with `$S/add_check.sh --id <id> --pcap check/pcap/benign-noise.<scenario>.pcap` (no `--benign`) and report the count as informational, as above.

**Lab traffic only.** The scenario traces are lab captures. Never tune a rule, a scenario or its knobs on the US26 or CIC-IDS2018 evaluation captures; a re-run against them is reported as post-hoc.

In the report, under *Results per trace* (never as a Checks row), each scenario trace gets its own provenance row (`lab capture`, `check/lab/benign-noise/`, sha256, frames, its `RESULT PASS` line) and its alert count, marked attached or excluded.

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

- A `heuristic` or `threshold` rule must stay silent on them: 0 alerts. An alert is a false positive: fix the rule if the look-alike can be told apart. Otherwise keep it, run it in the separate informational run (MMT's `test_rule.sh` has no `--extra`), put its alert count in the look-alike estimate and in the *Rules by strength* row; the run is at most PARTIAL.
- A `presence-only` or `policy` rule alerts on them by design (a cloud-storage SNI rule on cloud traffic, an executable-download rule on a download): run it in the separate informational run (MMT's `test_rule.sh` has no `--extra`), and report the count as the rule's base rate.
- A `signature` rule keeps them as ordinary gating scenarios.
- Every `heuristic`, `threshold` and `presence-only` rule, tagged or not, gets a written **look-alike estimate**: which benign traffic of a real network matches the signal, and how often (for example "every internal resolver relaying CDN answers: thousands of flows a day"). It goes in the report's *Rules by strength* row (`references/final-report.md`).

**Missing scenario.** Before montimage-projects/cyberlab#77 lands, the `benign-noise` template may lack these modes, and a scenario run can be BLOCKED. Then write `<scenario> unavailable: <reason>` in the *Rules by strength* row and in Uncertainty: the run is at most PARTIAL. `check_attack_signal.py --require-strength` prints `RESULT PARTIAL` (exit 3) for a missing scenario, and for a heuristic or threshold rule whose row still shows alerts on one. Never tune a rule on the scenario after seeing it alert, and never on the US26 or CIC-IDS2018 evaluation captures.

## Provenance in the report

For every pcap the report names its origin: `repo` (path), `public` (URL + SHA-256), `lab capture`, or `crafted`. Map cyberlab's `out/<trace>.provenance.json` `origin`:

| cyberlab `origin` | Report provenance | Cite |
|---|---|---|
| `lab capture` | `lab capture` | lab dir, `images` (server image and digest), `sha256`, `frames`, the trace's `RESULT PASS` line |
| `crafted (synthetic)` | `crafted` | `generator` (the `craft_pcap.py` command or `gen.py`), `sha256`; timing, rate and framing UNTESTED |

Calling a crafted pcap a lab capture is a false claim.

## Without cyberlab

When the Dependency Preflight probe reports `unavailable` (no usable `asm deps` and no local checkout), the acquire fails, or `cyberlab doctor` reports no Docker, say so in the report (Uncertainty: `cyberlab unavailable: <reason>`) and degrade, never skip silently. A variant that an external trace from Step 2 covers is tested on that trace in the main run, as before. For the other variants:

- Field-level rules: write an offline crafted pcap (below), provenance `crafted`.
- Window, rate, order or framing rules: the same crafted pcap only proves the fields; detection timing is UNTESTED and the status is at most PARTIAL.

When cyberlab runs but has no `benign-noise` template (`$CL/cyberlab templates` does not list it) or a scenario run is BLOCKED, write `benign scenarios unavailable: <reason>` in Uncertainty: the [default benign set](#default-benign-set) check is UNTESTED for those scenarios and the status is at most PARTIAL.

Offline Scapy pcap (install Scapy in a throwaway venv when missing: `python3 -m venv "$WORK/scapy-venv" && "$WORK/scapy-venv/bin/pip" install -q scapy`). Always an `Ether()` layer (raw-IP pcaps give MMT-DPI nothing) and a full TCP handshake on the protocol's standard port before the payload:

```python
from scapy.all import Ether, IP, TCP, Raw, wrpcap
C, S = "10.0.0.1", "10.0.0.2"
Ec = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
Es = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
def flow(sport, payload, dport=80):
    return [Ec/IP(src=C, dst=S)/TCP(sport=sport, dport=dport, flags="S", seq=100),
            Es/IP(src=S, dst=C)/TCP(sport=dport, dport=sport, flags="SA", seq=500, ack=101),
            Ec/IP(src=C, dst=S)/TCP(sport=sport, dport=dport, flags="A", seq=101, ack=501),
            Ec/IP(src=C, dst=S)/TCP(sport=sport, dport=dport, flags="PA", seq=101, ack=501)/Raw(payload)]
pkts  = flow(40001, b"GET / HTTP/1.1\r\nHost: v\r\nUser-Agent: <variant 1>\r\n\r\n")   # one flow per variant
pkts += flow(40002, b"GET /?q=<variant 2, url-encoded> HTTP/1.1\r\nHost: v\r\n\r\n")
wrpcap("variants.pcap", pkts)
```

Save the generator script in `check/lab/<id>.<short_name>/` next to the pcap it wrote.
