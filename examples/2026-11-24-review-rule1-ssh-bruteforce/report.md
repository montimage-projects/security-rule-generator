# Rule 1 — Several attempts to connect via ssh (brute force attack): PARTIAL

Rule 1 raised a brute-force alert whenever one host opened three ssh connections to a server in a few seconds, even when every login worked. A network monitor cannot see whether an ssh login failed, because that part of ssh is encrypted. The fixed rule uses a proxy: it counts sessions that end right after the key exchange, before the server has sent much. In the lab it is silent on the reported traffic itself — three git operations over SSH, 1 alert before, 0 after — and on four successful logins in a row (2 alerts before, 0 after), and still alerts on the brute-force traces. It is PARTIAL because an attacker who delays the close of each connection is no longer seen (1 alert before, 0 after), and because the proxy was measured on a few traces only.

## What was reported

> review and fix the rule 1, there are so many false positive: git over SSH triggers it

One sentence, no evidence. This is a lab reproduction of the field case described in issue #48, not field data. The review found its own traces: the stock check captures of mmt-security v1.2.20, lab captures of a Hydra brute force and of successful logins, and edited or crafted variants (`traces.md`). The complaint is reproduced twice: the original rule gives 1 alert on three `git ls-remote`/`git fetch` operations over SSH run one after the other, and 2 alerts on four successful password logins made the same way.

## Root cause

Classes: `state_not_observable`, plus `missing_state`.

The original rule looks at TCP flags only: a SYN to port 22, its SYN/ACK, then two more SYNs from the same source within a few seconds. It never asks what happened in those connections. The state it would need, "the login failed", is not on the wire: ssh authentication runs inside the encrypted transport. No rule can check it. This fix does not check it either.

## Fix options

Alerts of rule 1, from `candidates.txt`:

| Option | Fix class | `git-ssh` (benign) | `four-logins` (benign) | `hydra-ssh` | `stock-ssh-brute` | `three-conn` | `spaced` | `staggered-close` | `banner-check` (benign) | Decision |
|---|---|---|---|---|---|---|---|---|---|---|
| original | — | 1 | 2 | 1 | 4 | 1 | 1 | 1 | 2 | — |
| A: count 5 SYNs instead of 3 | threshold | 0 | 0 | 1 | 2 | 0 | 0 | 1 | 0 | rejected: a fifth login alerts again; both boundary traces lost |
| A2: every window cut to 1 s | threshold | 1 | 2 | 1 | 0 | 1 | 0 | 1 | 2 | rejected: false positive stays, stock attack check lost |
| B0: count short sessions, also those closed before the key exchange | state | 0 | 0 | 3 | 3 | 1 | 3 | 0 | 2 | rejected: port checks still alert |
| B: count short sessions that finished the key exchange | state | 0 | 0 | 3 | 3 | 1 | 3 | 0 | 0 | chosen |

How B works: for each connection to port 22 the rule notes where the server's `SSH_MSG_NEWKEYS` ends. When the connection is closed (first FIN or RST), it is "short" if the server sent fewer than 1024 bytes after that point. Three short closes between the same two hosts, each within 5 s of the one before, give an alert. The limit can be set with `MMT_SEC_SSH_SHORT_SESSION_BYTES`.

Why 1024: in the measured traces, refused sessions carry 200 to 632 encrypted server bytes and sessions that logged in carry 1184 to 1920 (`session-shape.txt`). With a limit of 512 the Hydra trace is lost (0 alerts); with 2000 the false positive is back (2 alerts).

Trade-offs of B: better precision on the reported traffic and on port checks; lower recall when closes are spread out; one embedded C function on every TCP packet and a static table of 4096 flows (cost not measured).

## Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Report valid | `feedback-validation.txt` | `RESULT VALID (4 warning(s))`, all `MISSING_EVIDENCE` | PASS |
| Original unchanged | `rules/1.ssh.upstream.xml` compared byte for byte with `rules/1.ssh.xml` of v1.2.20 | identical | PASS |
| Compile | `recall_guard.sh` | original built; fixed built with `-Werror` | PASS |
| False positive removed, reported traffic | `recall-guard.txt`, `git-ssh` | 1 → 0 | PASS |
| False positive removed, same kind | `recall-guard.txt`, `four-logins` | 2 → 0 | PASS |
| Other benign traces | `recall-guard.txt`, `one-login`, `banner-check` | 0 → 0, 2 → 0 | PASS |
| Other rule's traffic | `recall-guard.txt`, `stock-ssh-single` (`--silent`) | 0 → 0 | PASS |
| Recall, lab attack | `recall-guard.txt`, `hydra-ssh` | 1 → 3 | PASS |
| Recall, stock attack check | `recall-guard.txt`, `stock-ssh-brute`, `--expect-attack 3` with reason | 4 → 3 | PASS recall, FAIL expect (`ALERTS_REDUCED`), PARTIAL in the regression |
| Recall, boundary traces | `recall-guard.txt`, `three-conn`, `spaced` | 1 → 1, 1 → 3 | PASS |
| Recall, delayed closes | `recall-guard.txt`, `staggered-close` | 1 → 0 (`RECALL_LOSS`) | FAIL |
| Recall, slow attack | `recall-guard.txt`, `slow` | 0 → 0 (`RECALL_UNTESTED`) | FAIL |
| Known evasions | `recall-guard.txt`, 4 `--known-evasion` | `KNOWN_EVASION` | FAIL |
| Memory | `recall-guard.txt` | `PASS valgrind 11 run(s) clean`, one run per trace | PASS |
| Recall guard verdict | `recall-guard.txt` | `VERDICT PARTIAL (ALERTS_REDUCED, RECALL_LOSS, RECALL_UNTESTED, KNOWN_EVASION)` | PARTIAL |
| Regression, other rules | `regression-diff.txt` | 36 checks in both snapshots; no alert line of any other rule changed | PASS |
| Regression, rule 1 | `regression-diff.txt` | `1.ssh_brute` (attack) 4 → 3; `VERDICT PARTIAL (RECALL_LOSS)` | PARTIAL |

## Results per trace

From `recall-guard.txt`. Before = original rule, after = fixed rule.

| Trace label | Kind | Before | After |
|---|---|---|---|
| `hydra-ssh` | attack (lab capture) | 1 | 3 |
| `stock-ssh-brute` | attack (stock check) | 4 | 3 |
| `three-conn` | attack, boundary (EDITED) | 1 | 1 |
| `spaced` | attack, boundary (EDITED) | 1 | 3 |
| `staggered-close` | attack, evasion (EDITED) | 1 | 0 |
| `slow` | attack, evasion (EDITED) | 0 | 0 |
| `git-ssh` | benign, the reported traffic (lab capture) | 1 | 0 |
| `four-logins` | benign, same kind (lab capture) | 2 | 0 |
| `one-login` | benign (lab capture) | 0 | 0 |
| `banner-check` | benign (CRAFTED) | 2 | 0 |
| `stock-ssh-single` | other rule's traffic, must stay silent (stock check) | 0 | 0 |

## Regression on the stock checks

`regression_snapshot.sh` ran the whole rule set (95 rules) over the 36 stock checks, once with the original rule and once with the fixed one. `regression_diff.py`:

- other rules: no alert line changed;
- rule 1 appears on one check, `1.ssh_brute`, classed `attack`: 4 → 3 alerts. That trace holds five refused sessions and a sixth that logs in. The fixed rule alerts three times on the five refused sessions. The fourth upstream alert used the SYN of the session that logs in;
- expect file an upstream pull request has to update: `check/expect/1.ssh_brute.csv`.

## Artifacts

- Fixed rule: `rules/1.ssh.xml` (property id 1; header comment says what changed, why and when)
- Original: `rules/1.ssh.upstream.xml`
- Request: `feedback.json`, `brief.md`
- Audit: `research.md`; traces: `traces.md`
- Saved outputs: `feedback-validation.txt`, `recall-guard.txt`, `regression-before.txt`, `regression-after.txt`, `regression-diff.txt`, `regression-classes.txt`, `candidates.txt`, `session-shape.txt`

## Limits and assumptions

- The rule does not see a failed login. "Short session" is a proxy for it.
- Known evasion, measured: closes spread 6 s or more apart are not counted (`staggered-close` 1 → 0). The original rule catches this trace.
- Known evasion, measured: one connection every 6 s or more (`slow` 0 → 0). Same as the original rule.
- Known evasion, no trace: a client that makes the server send more than the limit before it closes.
- Known evasion, no trace: a session that is never closed (no FIN and no RST seen) is never counted.
- Possible false positive, no trace: a successful session that transfers almost nothing, three times in a few seconds. Three refused logins by a misconfigured client alert too; that is what the rule is for.
- The reported traffic is covered: three `git ls-remote`/`git fetch` operations over SSH, key auth, captured server-side (`git-ssh`, 1 → 0). Git sessions move more server data than the byte limit allows a "short" session to hold (1712–2880 encrypted server bytes, `session-shape.txt`), so other git servers or repository sizes are safe too as long as they stay above it. Password-login automation of the same shape is covered by `four-logins`.
- The 1024-byte limit comes from two server setups and two clients (Hydra with libssh, OpenSSH). Other servers, banners or authentication methods can move both groups. Tune `MMT_SEC_SSH_SHORT_SESSION_BYTES` on site.
- A NEWKEYS packet with padding other than the minimal 10 bytes, or split over two TCP segments, is not recognised; that session is then not counted. Not measured.
- The edited traces change timestamps only. They are not captures of a real slow attacker.
- IPv4 only, port 22 only, as upstream.
- State is one static table of 4096 flows shared by all threads; colliding flows overwrite each other. Multi-thread runs and the per-packet cost were not measured.
- valgrind only; the harness has no ASan path.

## Decision

PARTIAL: do not merge this as a drop-in replacement without a reviewer accepting the trade.

- If the site's problem is automation over ssh: deploy the fixed rule, set the byte limit after looking at local sessions, and keep in mind the delayed-close evasion.
- If losing the delayed-close case is not acceptable: keep the upstream rule and suppress alerts for the known automation sources instead.
- An upstream pull request would carry `rules/1.ssh.xml` and an updated `check/expect/1.ssh_brute.csv` (3 alerts instead of 4), and should add a benign check of repeated successful logins. It needs a maintainer's decision on the recall loss first.
- Next evidence worth having: a capture of very short successful sessions, and a brute force with another tool and server.
