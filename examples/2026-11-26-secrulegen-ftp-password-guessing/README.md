# Playbook: FTP password guessing (T1110.001) with `secrulegen`, an Anthropic model and a cyberlab lab

One unattended `mmt-rule-generator` run, kept as a worked example of the **input**, the **workflow** the agent follows and the **output** it leaves behind. The run reached **COMPLETE**. Rule 230 alerts on 5 failed FTP logins (server reply `530`) from one server to one client within 60 s. It fired on both lab attack captures and stayed silent on both benign ones.

| | |
|---|---|
| Date | 2026-11-26 ([#57](https://github.com/montimage-projects/security-rule-generator/issues/57)) |
| Tool | `secrulegen` in the container image `secrulegen:issue57` (built from `main` at 40098e4), host Docker socket mounted |
| Model | `anthropic:claude-sonnet-5-5` |
| Skill | `mmt-rule-generator`, Steps 0–9, unattended (`PR: no`, `Issue: no`) |
| Duration | about 8 minutes; 70 tool calls |
| Result | COMPLETE, rule 230 ([report.md](report.md)) |
| Run record | [docs/live-runs/2026-11-26-anthropic-labs/](../../docs/live-runs/2026-11-26-anthropic-labs/): `summary.md`, `result.json`, `doctor.txt`, compile verdict, independent replay |

## 1. Input

```text
T1110.001 — password guessing against an FTP server: many failed logins (530 replies) from one client within a short time
```

An ATT&CK id plus one sentence that names the protocol and the observable. On its own, `T1110.001` could mean SSH, RDP, SMB and more. The sentence picks FTP and says what to count.

**Why this input reaches COMPLETE.** A run ends COMPLETE only when the rule needs no DPI workaround and a lab provides real traffic:

- MMT-DPI extracts `ftp.packet_response_code` natively, so the feasibility verdict is SUPPORTED.
- cyberlab ships an `ftp-bruteforce` template, so the agent can build a lab and capture real attack and benign traffic.

By contrast, Log4Shell (CVE-2021-44228) needs a raw TCP-payload scan for headers MMT-DPI does not extract. That is a WORKAROUND, which caps the run at PARTIAL even with labs; see the [2026-11-25 run](../../docs/live-runs/2026-11-25-anthropic/report.md).

## 2. Run it

Prerequisites: Docker, the image, and an Anthropic key in a file with mode 600.

```bash
docker build -t secrulegen:dev .
scripts/live_run.sh --model anthropic:claude-sonnet-5-5 --api-key-file <key file> --docker-socket \
  --input 'T1110.001 — password guessing against an FTP server: many failed logins (530 replies) from one client within a short time' \
  --out "$PWD/live-run-ftp"        # must be on a path Docker can share (on macOS: under /Users)
```

`--docker-socket` mounts the host Docker socket so cyberlab can start its lab containers. **This gives the container, and the unattended agent in it, root on the Docker host.** Use a machine you are willing to give it.

What the script does before spending anything on the model:
1. It copies the image's mmt-security checkout and cyberlab into `--out` and mounts `--out` at the same absolute path inside the container. Lab containers resolve bind mounts on the host, so the paths must match.
2. It runs `secrulegen doctor` and stops with exit 5 unless every line is `ok` ([doctor.txt](../../docs/live-runs/2026-11-26-anthropic-labs/doctor.txt)).
3. It runs `secrulegen preflight`, a single tool-call check against the model.

The run itself is `secrulegen run mmt-rule-generator '<input>' --unattended --json --model … --work <out>/work --checkout <out>/mmt-security`. Afterwards the script compiles every rule the run produced with `-Werror` itself. The compile verdict therefore does not depend on what the model claims.

## 3. Workflow: what the agent did

The numbers in the Calls column refer to [run/trace.md](run/trace.md), the full tool-call sequence taken from the run's checkpoint store. The agent's own step reports are in [run/step-reports.md](run/step-reports.md).

| Step | Calls | What happened | Evidence |
|---|---|---|---|
| 0 Preflight | 0–10 | Read `SKILL.md` and synced the checkout. Confirmed the engine binaries and MMT-DPI 1.11.0. Ran a regression baseline (0 failing of 36) and found cyberlab (local checkout). | [regression-baseline.txt](regression-baseline.txt) |
| 1 Intake | 11–12 | Took rule id 230 from `next_rule_id.sh`. Proposed the variant, intent, threshold and `PR: no`; the unattended runner recorded the default answer. | [brief.md](brief.md), [run/questions.md](run/questions.md) |
| 2 Research | 13–24 | Fetched ATT&CK T1110.001 and RFC 959 (`530 Not logged in.`). Searched existing rules: rule 48 (FTP bounce) is the only FTP rule. Checked DPI fields with `dpi_lookup.py`. Looked for public FTP brute-force pcaps and found none. | [research.md](research.md) |
| 3 Explain and design | 25–27 | Design: a 5-event `THEN` chain on `530` replies, events 2–5 tied to event 1 by server and client address but not by port, 60 s. Approved through the recorded default answer. | [run/questions.md](run/questions.md) |
| 4 DPI feasibility | 28–38 | Built a cyberlab mission from the `ftp-bruteforce` template: a ProFTPD victim and four generator modes (one connection per guess, several guesses per connection, a good login, a typo then a good login). Captured and verified each trace. `probe_attrs.sh` showed `ftp.packet_response_code` populated on every trace, so the verdict is SUPPORTED. | [lab/230.ftp_bruteforce/](lab/230.ftp_bruteforce/) (`mission.md`, `attack.py`, `out/*.pcap`, `*.provenance.json`, `verify.json`) |
| 5 Write the rule | 39–43 | Wrote `rules/230.ftp_password_guessing.xml`, which passed xmllint. | [rules/](rules/) |
| 6 Test and improve | 44–61 | Tested on the four lab traces. Threshold boundary: the first 4 failures gave 0 alerts, the first 5 gave 1. Window boundary used retimed copies of the attack trace. That test showed nested `THEN` windows let a 5-reply burst span about 120 s, so the agent added an explicit `meta.utime` bound (`em_ftp_within_window`): 2 design iterations. Valgrind was clean. Compared with rule 48. | [test-final.txt](test-final.txt), [compare/](compare/) |
| 7 Integrate | 62–66 | Registered both attack pcaps in `check/` with `add_check.sh`; `make _check` printed OK. Regression after: 0 failing of 38. | [check/](check/), [regression-after.txt](regression-after.txt) |
| 8–9 Report, archive | 67–69 | Wrote `report.md` (Result, Evidence, Uncertainty, Decision) and archived this bundle. No PR or issue was opened: the run was unattended with `PR: no`. | [report.md](report.md) |

Two points about the unattended mode show here:
- **Questions:** the skill still asks its questions (intake, design), and `secrulegen` answers each with the recommended default and records it in `questions.md`. Review those answers before you trust the rule. In this run the 5-per-60-s threshold is an assumption.
- **Labs:** the agent did not use a prepared lab. It wrote its own mission (`attack.py`, `expect.json`, the victim image) from the cyberlab template, and every pcap carries a provenance file and a `verify.json` check.

## 4. Output

The bundle mirrors the mmt-security tree, as every example in [examples/](../README.md) does:

| Path | Contents |
|---|---|
| [brief.md](brief.md), [research.md](research.md) | Intake decisions; sources and indicators |
| [rules/230.ftp_password_guessing.xml](rules/230.ftp_password_guessing.xml) | The rule |
| [check/pcap/](check/pcap/), [check/expect/](check/expect/) | Attack pcaps and expected alerts registered in mmt-security's `check/` suite |
| [lab/230.ftp_bruteforce/](lab/230.ftp_bruteforce/) | The cyberlab mission (re-runnable with `cyberlab`) and its four captured traces with provenance |
| [compare/](compare/) | The new rule against rule 48, plus the boundary pcaps and the `stretch.py` retimer |
| [regression-baseline.txt](regression-baseline.txt), [regression-after.txt](regression-after.txt), [test-final.txt](test-final.txt) | Harness output |
| [report.md](report.md) | Final report |
| [run/](run/) | How the run went: tool-call trace, step reports, questions and recorded answers |

Results on the lab captures (from `test-final.txt`, confirmed by an [independent replay](../../docs/live-runs/2026-11-26-anthropic-labs/replay.txt)):

| Trace | Role | 530 replies | Rule 230 alerts |
|---|---|---|---|
| `attack.pcap` | attack, one connection per guess | 8 | 4 |
| `attack-session.pcap` | attack, 3 guesses per connection | 9 | 5 |
| `benign.pcap` | one good login | 0 | 0 |
| `benign-typo.pcap` | one typo, then a good login | 1 | 0 |

N failures inside the window give N−4 alerts, because the 5-reply windows overlap.

## 5. Check it yourself

```bash
# replay the rule on the four lab pcaps (no model, no network)
docker run --rm -v "$PWD:/repo:ro" --entrypoint bash secrulegen:dev \
  /repo/docs/live-runs/2026-11-26-anthropic-labs/replay.sh

# or drop it into an mmt-security checkout and run its check suite
cp rules/230.ftp_password_guessing.xml   <mmt-security>/rules/
cp check/pcap/230.*.pcap                 <mmt-security>/check/pcap/
cp check/expect/230.*.csv                <mmt-security>/check/expect/
```

## 6. Reusing this playbook for another attack

1. **Pick an input that can be COMPLETE.** Name the protocol and the observable, not just an id. Check that MMT-DPI extracts the field (`skills/mmt-rule-generator/scripts/dpi_lookup.py check <proto.field>`) and that cyberlab has a matching template (`ls <cyberlab>/skills/cyberlab/assets/labs/`: `ftp-bruteforce`, `h2c-rapid-reset`, `http-payloads`, `port-scan`, `protocol-capture`). Without a native field the result is at most PARTIAL.
2. **Run with `--docker-socket`** on a disposable or trusted Docker host, with `--out` on a shared path. If `doctor` fails, fix what it names; no money has been spent yet.
3. **Read the run directory, not only the status:** `summary.md` (status and the script's own compile verdict), `work/questions.md` (the answers recorded for you), then `work/report.md` (the Uncertainty section lists assumptions such as thresholds).
4. **Confirm the counts outside the model.** Replay the rule on the lab pcaps, as `replay.sh` does.
5. **Keep the bundle.** The skill archives it under `<out>/work/examples/<date>-<name>/`. Copy it to `examples/`, replace host paths with `<run dir>`, and add a row to [examples/README.md](../README.md).

## Limits

- The threshold of 5 failures in 60 s is ASSUMED, with no site policy behind it. A NAT gateway shared by many users, or a monitor that logs in often, can reach it.
- Not detected: slow guessing (more than 60 s from the first to the fifth failure), password spraying across servers (T1110.003), and FTPS.
- One FTP server implementation was seen (ProFTPD). The 60 s window was tested on retimed copies of the lab trace, not on fresh captures.
- One run with one model on Docker Desktop (macOS, arm64). Another model, or the same model again, may take a different path.
