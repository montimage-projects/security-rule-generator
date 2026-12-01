# Rule 25 — Overlapping unordered IP fragmentation (ip_frag): PARTIAL

Rule 25 is meant to catch overlapping IPv4 fragments that arrive in reverse order: a fragment, then a fragment of the same datagram with a lower offset whose data runs into it. That is an evasion, because receivers and inspection devices can keep different copies of the overlapping bytes. The rule as deployed starts only on fragments whose IP identification is above 0. The same attack sent with ID 0 is never seen. The fixed rule drops that guard and puts the check it stood in for in its place: the second packet must itself be a fragment. It catches the ID-0 attack (crafted-reverse-id0: 0 -> 1 alert, crafted-labshape-id0: 0 -> 3) and stays silent on 5 benign traces, including one built to trip a rule with the guard simply deleted. Both verdicts are COMPLETE. The status is PARTIAL because every attack trace is synthetic. The lab's Docker bridge dropped the overlapping datagrams, so no capture of the attack exists.

## What was reported

"rule 25 (overlapping IP fragments, reverse/lower offset) misses the attack when the fragments carry IP ID 0." (`feedback.json`, type false_negative, source lab_reproduction)

This is a lab reproduction, not field data. No capture came with it. Evidence ladder (`traces.md`):

- rung 1: the sentence;
- rung 2: nothing shipped;
- rung 3: a cyberlab lab that produced the benign capture. The attack capture failed: 0 frames, because the bridge's netfilter defragmentation drops overlapping datagrams whatever their ID;
- rung 4: the stock checks.

The miss is reproduced on scapy-crafted traces: the stock reverse-overlap check with its ID set to 0 gives 0 alerts with the original rule.

## How the attack works and how the rule detects it (added on 2026-11-27, after the run)

_Added for [#62](https://github.com/montimage-projects/security-rule-generator/issues/62), after the run: written from the rule files and this report, with sources limited to those already recorded in the repository. Each rule file gained a matching `Attack:` / `Signal:` / `Sources:` header comment; no rule logic changed._

### Rule 25 — Overlapping out-of-order IPv4 fragments (evasion)

**Attack.** The attacker splits an IPv4 datagram into fragments that overlap, sending a fragment and then a fragment of the same datagram with a lower offset whose data runs into the first. Receivers and inspection devices resolve overlaps differently (first copy wins or last copy wins), so a filter or IDS can inspect one version of the bytes while the end host reassembles another, and an attack payload slips through (RFC 1858). The fragments can carry any IP identification, 0 included, since RFC 6864 allows it.

**Signal.** IPv4, sender to receiver: a fragment with a non-zero offset, then within 10 ms a packet from the same source to the same destination with the same IP identification that is itself a fragment (MF = 1 or a non-zero offset), has a lower offset, and whose data reaches past the first fragment's offset (`frag_offset.1 - frag_offset.2 < tot_len.2 - header_len.2`). Distinctive because ordinary fragmentation produces adjacent, non-overlapping fragments, so a lower-offset fragment that runs into a later one has no legitimate reason.

**Rule logic.** Event 1: `ip.frag_offset > 0` and `ip.src != ip.dst`. Event 2, 0 to 10 ms later: `ip.identification == ip.identification.1`, `(ip.mf_flag == 1) || (ip.frag_offset > 0)`, `ip.frag_offset < ip.frag_offset.1`, `((ip.frag_offset.1 - ip.frag_offset) + ip.header_len) < ip.tot_len`, and the same addresses. The review removed the `ip.identification > 0` guard from event 1, which made the rule miss every ID-0 attack, and added the fragment test to event 2 in its place, so an unfragmented packet with the same ID is not taken for an earlier fragment.

**Look-alikes.** Linux sends ID 0 on unfragmented DF packets such as SYN-ACKs; the fragment test in event 2 keeps them out (crafted ID-0 DF trace: 0 alerts, against 3 with the guard simply deleted; lab benign ID-0 capture: 0). A fragment followed within 10 ms by an unfragmented packet reusing its ID no longer alerts (1 to 0), which is correct since it is not an overlap. Normal fragment trains from Linux stay silent; the rule is typed EVASION because overlapping fragments are allowed by the standard.

**Evasions.** From the rule's conditions, not tested: an overlap sent in increasing offset order (the lower fragment first) does not match, since event 2 must have a lower offset than event 1; neither do overlapping fragments more than 10 ms apart, nor IPv6 fragments. Every attack trace is synthetic: the lab's Docker bridge defragmented and dropped the overlapping datagrams, so no real capture of the attack exists.

**Sources.**
- Attack: https://www.rfc-editor.org/rfc/rfc1858 — RFC 1858 describes the overlapping-fragment attack that rewrites data a filter already inspected
- Attack: https://www.rfc-editor.org/rfc/rfc6864 — RFC 6864 allows any IPv4 ID value, 0 included, which is why the review removed the ID > 0 condition
- Detection: none found — searched: the run's report.md, research.md, README.md and brief.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json
- CVE: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json


## Root cause

Class: logic. Event 1 requires `ip.identification > 0`. The guard has been there since the first version of the rule (b97e8ff, 2017, no reason given), and c090083 kept it. Event 1's `ip.frag_offset > 0` already makes it a fragment, so the guard adds nothing there. What it really did was keep unfragmented packets out of event 2. Event 2 matches any packet with the same ID and addresses, a lower offset and enough length, and an unfragmented packet has offset 0. Linux sends ID 0 on DF packets that have no per-socket counter (the victim's SYN-ACKs in `lab-benign-id0`). Measured: with the guard deleted and nothing else changed, `crafted-benign-id0-df` gives 3 alerts, and each one's event_2 is a 228-byte unfragmented DF packet with ID 0 (`candidates.txt`). Details in `research.md`.

## Fix options

| Option | crafted-reverse-id0 | crafted-labshape-id0 | crafted-lower-mf0 | crafted-benign-id0-df | crafted-idreuse-unfrag | Trade-off | Decision |
|---|---|---|---|---|---|---|---|
| original | 0 | 0 | 1 | 0 | 1 | misses every ID-0 attack | superseded |
| C1 delete the guard | 1 | 3 | 2 | **3** | 2 | an unfragmented ID-0 packet is taken for a fragment | rejected: new false positives |
| C2 delete the guard, event 2 must be a fragment (MF=1 or offset > 0) | 1 | 3 | 2 | 0 | 0 | also drops the original's alert on a non-overlap with a nonzero ID | **chosen** |
| C3 C2's test only when the ID is 0 | 1 | 3 | 2 | 0 | 1 | nonzero IDs unchanged; keeps the ID as a proxy | rejected |

All four give 1 on `stock-reverse` and 0 on `stock-linux-benign`, `stock-trains-benign` and `lab-benign-id0`.

## The fix

`rules/25.ip_frag.xml`, same property id 25, same file name, same two events.

It replaces `rules/25.ip_frag.upstream.xml`, the superseded original. Despite the skill's `.upstream.xml` file name, that original comes from the montimage-projects/mmt-security fork at commit 1f4a603 (`feedback.json` origin `fork`), not from Montimage/mmt-security.

- Event 1: `((ip.frag_offset > 0) && (ip.src != ip.dst))`. The guard `ip.identification > 0` is gone.
- Event 2: adds `((ip.mf_flag == 1) || (ip.frag_offset > 0))` in front of the unchanged identification, offset, length and address tests.
- The header comment says any identification qualifies, 0 included (RFC 6864), and why the second packet must be a fragment.

## Checks

| Gate | Tool | Result |
|---|---|---|
| compile | compile_rule, fixed rule with -Werror | PASS (`recall-guard.txt`) |
| recall guard | recall_guard.sh, 4 attack, 5 benign, 11 silent traces | VERDICT COMPLETE |
| regression diff | regression_snapshot.sh x2 + regression_diff.py, 97 stock checks, 94 rules | VERDICT COMPLETE |
| memory | valgrind on every fixed-rule run | PASS valgrind 20 run(s) clean |
| leak check | check_bundle.sh with an agent-built deny file | RESULT CLEAN |

## Results per trace

| Label | Kind | Original | Fixed |
|---|---|---|---|
| stock-reverse | attack | 1 | 1 |
| crafted-reverse-id0 | attack | 0 | 1 |
| crafted-labshape-id0 | attack | 0 | 3 |
| crafted-lower-mf0 | attack | 1 | 2 |
| stock-linux-benign | benign | 0 | 0 |
| stock-trains-benign | benign | 0 | 0 |
| lab-benign-id0 | benign | 0 | 0 |
| crafted-benign-id0-df | benign | 0 | 0 |
| crafted-idreuse-unfrag | benign | 1 | 0 |
| 11 silent traces (stock checks of rules 8, 9, 19, 21, 22, 23, 24 x2, 25-unordered-old, 51/53, 53) | silent | 0 each | 0 each |

## Regression on the stock checks

VERDICT COMPLETE: no line of any other rule changed. Rule 25 alerts only on `25.ip_frag_overlap_reverse` (classed attack), 1 -> 1. Its alert line changed, because event_2 now lists `["ip.mf_flag",1]`. An upstream PR carries:

```
EXPECT check/expect/25.ip_frag_overlap_reverse.csv
```

The triage expected movement on the fragment checks and on 19.SQLI. There is none. No stock check holds an ID-0 fragment. 19.SQLI reuses ID 1 across its two datagrams, but its 8-byte fragments never reach into each other (`research.md`).

## Limits and assumptions

- **Synthetic attack evidence (the reason for PARTIAL).** Every attack trace was made by a generator: the stock check and the scapy-crafted ones. The lab could not deliver the attack, because the Docker bridge's defragmentation drops overlapping datagrams before the victim. The recall guard did not flag this: its codes are about counts, not provenance.
- **Behaviour change for nonzero IDs.** A fragment followed within 10 ms by an unfragmented packet that reuses its ID no longer alerts (`crafted-idreuse-unfrag`: 1 -> 0). It is not an overlap, since no receiver reassembles a complete datagram with fragments, but the original alerted on it.
- **Same guard elsewhere.** Rules 21, 22, 23, 24 and 75 start with the same `ip.identification > 0` and would need the same change: drop the guard, and in 21, 23 and 75 add the explicit fragment test to the second event. They were not touched (one complaint, one fix) and not measured.
- **Engine and DPI versions.** Measured with mmt-security 1.2.22 and MMT-DPI 1.10.2. The test bed's generated `mmt_dpi.h` names MMT-DPI 1.7.10. The attribute probe ran against 1.10.2 (`attribute-probe.txt`).
- The deny file given to `check_bundle.sh` was built by the agent, not by the operator. The check ran on the bundle's relative path, because the absolute path contains deny terms.
- `regression-before.txt` ends "rule 25 replaced by the fixed file": that is the snapshot script's fixed wording. The before snapshot was taken with the original rule (`--replace 25=original.xml`).

## Decision

Adopt the fixed rule. Update `check/expect/25.ip_frag_overlap_reverse.csv` for the new `ip.mf_flag` attribute in event_2. Open separate reviews for rules 21-24 and 75. Unattended decisions are in `questions.md`. A capture of the attack from a path that does not defragment (a host-to-host link, or a capture in the sender's namespace) would lift the PARTIAL.
