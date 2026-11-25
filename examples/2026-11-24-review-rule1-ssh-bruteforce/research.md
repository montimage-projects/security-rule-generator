# Audit notes — rule 1, false positive on repeated ssh sessions

Test bed: clean upstream mmt-security v1.2.20, built in a Linux container without network. All runs happened there.

## 1. Request → report

`validate_feedback.py --from-text "<the sentence>"` gave rule 1, type `false_positive`. `feedback.json` validates (4 warnings, all `MISSING_EVIDENCE`: no capture, no counts, no sample alert, no engine version). `report.source` is `lab_reproduction`: this is the field case of issue #48 replayed in a lab, not field data.

## 2. What the original rule does

`rules/1.ssh.upstream.xml`, four events, TCP flags only:

1. a SYN to port 22;
2. the SYN/ACK from port 22 back to that client, within 3 s;
3. a second SYN to port 22 from the same source to the same server;
4. a third one, within 3 s of event 3. The two halves sit in a 5 s window.

So: three connection attempts to one ssh server in a few seconds, one of them answered.

## 3. Assumptions that can misfire

| # | Assumption in the XML | How it fails | Class |
|---|---|---|---|
| a | three connections in a few seconds are three failed logins | automation opens many good sessions (git, ansible, scp loops) | `missing_state` |
| b | the rule could check the login result | it cannot: ssh authentication is encrypted (RFC 4252 runs inside the RFC 4253 transport) | `state_not_observable` |
| c | a SYN to port 22 is a login attempt | a port check or banner grab opens a connection and never reaches authentication | `missing_state` |
| d | an attacker is fast | one connection every 6 s or more is never counted | `threshold` (already true upstream) |
| e | only the first SYN needs an answer | events 3 and 4 match SYNs that the server never answers | `missing_state` (not tested here) |

Root cause of the report: (a), and it cannot be fixed properly because of (b). Classes: `state_not_observable` plus `missing_state`.

## 4. Evidence ladder

- Rung 1, supplied traces: none.
- Rung 2, stock checks: `stock-ssh-brute` (the rule's own attack check) and `stock-ssh-single`. The before snapshot of all 36 stock checks shows rule 1 on one check only, `1.ssh_brute`, with 4 alerts (`regression-before.txt`). No stock check shows the false positive.
- Rung 3, lab traces: `hydra-ssh` (attack), `git-ssh` (the reported traffic: three git operations over SSH, key auth), `four-logins` (the same kind of automation with password login), `one-login`.
- Rung 4, edited or crafted: `three-conn`, `spaced`, `slow`, `staggered-close` (EDITED from `hydra-ssh`), `banner-check` (CRAFTED). Recipes in `traces.md`.

Reproduction with the original rule (`candidates.txt`, block `original`): `git-ssh` 1 alert, `four-logins` 2 alerts, `one-login` 0, `hydra-ssh` 1, `stock-ssh-brute` 4. The complaint is reproduced: three git operations over SSH in 0.3 s raise one brute-force alert, and four good logins in a row raise two.

The crafted `banner-check` trace shows assumption (c): 2 alerts from the original rule for four port checks.

Why `hydra-ssh` gives 1 alert with five connections and `stock-ssh-brute` gives 4 with six was not investigated. The counts are what the engine printed.

## 5. What is on the wire

`session-shape.txt` lists every connection of the real traces. Bytes sent by the server after its `SSH_MSG_NEWKEYS` (so: encrypted bytes):

| Trace | Session | Encrypted server bytes |
|---|---|---|
| `hydra-ssh` | target check, no password tried | 404 |
| `hydra-ssh` | about 3 refused passwords | 632 (four sessions) |
| `stock-ssh-brute` | refused | 200 (five sessions) |
| `stock-ssh-brute` | logged in, still open at the end | 1184 |
| `four-logins` | logged in, one command line | 1748 (four sessions) |
| `one-login` | logged in, two commands | 1920 |
| `git-ssh` | `ls-remote` | 1712 (two sessions) |
| `git-ssh` | `fetch` | 2880 |

Refused sessions: 200 to 632. Sessions that logged in: 1184 to 2880. The gap exists in these traces. It is not a law: see the limits below.

Other shapes were looked at in the same file and do not separate the two groups:

- duration: refused sessions last 0.085 s to 2.495 s, good ones 0.212 s to 0.237 s;
- total server bytes: 1753 to 2169 refused, 3153 to 4309 good, but the key-exchange part depends on the client and server algorithms, so the count after NEWKEYS is the cleaner one;
- encrypted client bytes: 164 to 632 refused, 724 to 1460 good: the groups almost touch;
- who closes first: the client, in every closed session.

## 6. Candidates

All numbers from `candidates.txt` (alerts of rule 1; attack traces should be > 0, benign ones 0).

| Trace | kind | original | A: 5 SYNs | A2: windows 1 s | B0: shape, pre-kex closes counted | B: shape (chosen) |
|---|---|---|---|---|---|---|
| `hydra-ssh` | attack | 1 | 1 | 1 | 3 | 3 |
| `stock-ssh-brute` | attack | 4 | 2 | 0 | 3 | 3 |
| `three-conn` | attack, boundary | 1 | 0 | 1 | 1 | 1 |
| `spaced` | attack, boundary | 1 | 0 | 0 | 3 | 3 |
| `slow` | attack, evasion | 0 | 0 | 0 | 0 | 0 |
| `staggered-close` | attack, evasion | 1 | 1 | 1 | 0 | 0 |
| `git-ssh` | benign, reported traffic | 1 | 0 | 1 | 0 | 0 |
| `four-logins` | benign | 2 | 0 | 2 | 0 | 0 |
| `one-login` | benign | 0 | 0 | 0 | 0 | 0 |
| `stock-ssh-single` | other rule's traffic | 0 | 0 | 0 | 0 | 0 |
| `banner-check` | benign | 2 | 0 | 2 | 2 | 0 |

- **A — raise the count to 5 SYNs** (two more SYN events, same windows). Fix class `threshold`. Silent on `four-logins` only because that trace has four connections; a fifth login would alert again. Loses `three-conn` and `spaced` and half of the stock check (4 → 2). Rejected: it moves the problem and loses recall on both boundary traces.
- **A2 — cut every window to 1 s.** Fix class `threshold`. The false positive stays (2) because automation is fast, and the stock attack check is lost (4 → 0). Rejected.
- **B0 — count short sessions, a connection closed before the key exchange counts as short.** Fix class `state`. Removes the reported false positive, keeps the port-check one (`banner-check` 2). Rejected in favour of B.
- **B — count short sessions that finished the key exchange.** Fix class `state`. Chosen. A session is counted when it is closed (first FIN or RST) and the server sent fewer than 1024 bytes after its NEWKEYS. Three such closes between the same two hosts, each within 5 s of the one before, give an alert.

Sensitivity of B to its byte limit (`MMT_SEC_SSH_SHORT_SESSION_BYTES`, `candidates.txt`):

| Limit | `hydra-ssh` | `stock-ssh-brute` | `four-logins` | `git-ssh` |
|---|---|---|---|---|
| 300 | 0 | 3 | 0 | 0 |
| 512 | 0 | 3 | 0 | 0 |
| 700 | 3 | 3 | 0 | 0 |
| 1024 (default) | 3 | 3 | 0 | 0 |
| 1500 | 3 | 3 | 0 | 0 |
| 2000 | 3 | 3 | 2 | 0 |

The default sits between the largest refused session (632) and the smallest logged-in one (1184). Too low loses the Hydra trace, too high brings the false positive back.

## 7. What B costs

- `staggered-close`: 1 → 0. The attacker tries passwords at full speed and closes the connections 6 s apart. The original rule counts SYNs and still alerts. B judges a session when it closes and misses it. This is a recall loss against the original.
- `stock-ssh-brute`: 4 → 3. The five refused sessions give three windows of three. The fourth upstream alert used the SYN of the sixth session, the one that logs in.
- `slow`: 0 → 0. Same blind spot as upstream.
- Not covered by any trace: a client that makes the server send more than the limit before closing (extra requests that the server answers); a session that is never closed; a successful session that transfers almost nothing (for example a remote command without output); other ssh servers and other key-exchange settings; a NEWKEYS packet with other padding or split over two TCP segments (then the session is not counted).
- The embedded function runs on every TCP packet and keeps one static table of 4096 flows shared by all threads. Cost and multi-thread behaviour were not measured.

## 8. Stock checks carrying rule 1

`regression-classes.txt`:

- `1.ssh_brute` — `attack`: it is the rule's own upstream attack check (five refused sessions, then a login).

No other stock check carries rule 1, before or after. No alert line of any other rule changed (`regression-diff.txt`).

## 9. Status

recall_guard: `VERDICT PARTIAL (RECALL_LOSS, RECALL_UNTESTED, KNOWN_EVASION)`. regression_diff: `VERDICT PARTIAL (RECALL_LOSS)`. Worst of the two: PARTIAL.
