# Rule 214 — Detect unexpected DICOM A-ABORT PDU: PARTIAL

Rule 214 alerted on every DICOM A-ABORT that starts a TCP segment. Its comment says an A-ABORT "may indicate abort injection attack", but the rule never checks for one. The DICOM upper-layer state table (PS3.8 9.2.3) accepts a received A-ABORT in every state, so no A-ABORT is unexpected by itself.

The fixed rule makes "unexpected" concrete. It alerts on an A-ABORT that its claimed sender never sent. The evidence is the sender's own TCP stack: after the receiver closes, the real sender answers at the A-ABORT's own sequence number, because it never sent those 10 bytes. An endpoint that did send the A-ABORT moves on past it.

Results in this run's DICOM lab:
- Normal aborts go from 7 → 0 alerts on 7 lab captures: cancel by the SCP, DCMTK `--abort`, DIMSE timeouts, SCP network timeout, ACSE timeout, and no accepted presentation context.
- The stock `dicom_tracker_edges` check goes from 1 → 0.
- Every live A-ABORT injection that took effect still alerts: 5 traces, 1 alert each.

The result is PARTIAL for three reasons:
- Two injections that lost the race against the real sender, and that the receiver dropped as duplicate data, are no longer reported (1 → 0 each).
- One injection trace goes from 2 → 1, because the original's second alert was the real SCU's own later abort.
- Three evasions are declared.

## What was reported

> rule 214 (unexpected A-ABORT) alerts on every A-ABORT, including normal ones: a cancelled transfer, an SCU/SCP timeout, a rejected association.

The report is a lab reproduction, one sentence with no evidence (`feedback.json`, `feedback-validation.txt`: `RESULT VALID (4 warning(s))`, all `MISSING_EVIDENCE`).

| Rung | Result |
|---|---|
| 1. Report | the sentence only |
| 2. Shipped traces | none |
| 3. Lab captures | reproduced: 1 alert on each of 7 of the 13 benign lab captures, all normal aborts |
| 4. Stock checks | 1 alert, on `dicom_tracker_edges` (a well-formed A-ABORT ending a crafted association). `make check` excludes 214 in every DICOM `.opt`, and no check holds a 214 attack |

Per case of the complaint:
- **Cancelled transfer.** Reproduced when the SCP cancels (1) and with DCMTK `storescu --abort` (1). Not reproduced when a pynetdicom SCU calls `abort()` mid-C-STORE (0). pynetdicom sends that A-ABORT after the dataset, in the same segment as the last data, so mmt-dpi does not read it.
- **Timeout.** Reproduced for the DIMSE timeout (DCMTK 1, pynetdicom 1), the SCP network timeout (1) and the pynetdicom ACSE timeout (1). DCMTK's ACSE timeout sends no A-ABORT (0).
- **Rejected association.** Not reproduced. It is an A-ASSOCIATE-RJ with no A-ABORT, for DCMTK and for pynetdicom (0 and 0). The separate case "accepted with no presentation context" reproduces with pynetdicom (1, Source 2), not with DCMTK (0).

## How the attack works and how the rule detects it (added on 2026-11-27, after the run)

_Added for [#62](https://github.com/montimage-projects/security-rule-generator/issues/62), after the run: written from the rule files and this report, with sources limited to those already recorded in the repository. Each rule file gained a matching `Attack:` / `Signal:` / `Sources:` header comment; no rule logic changed._

### Rule 214 — DICOM A-ABORT injection

**Attack.** An attacker who knows a DICOM association's TCP 4-tuple and the next sequence number of one endpoint (an injector) writes a 10-byte A-ABORT PDU (type 7) at that sequence number, spoofing that endpoint. The receiver accepts it, tears down the association and closes the connection, so the transfer (an image store, a query) is cut off. The forged PDU's Source and Reason fields look exactly like those of a real abort.

**Signal.** DICOM upper layer over TCP, one direction: an A-ABORT PDU at the start of a TCP segment at sequence number S, then, within 10 s, a segment from the same endpoint on the same 4-tuple, again at sequence number S and shorter than the A-ABORT segment. Distinctive because the claimed sender's stack never sent those 10 bytes, so it keeps answering at S (a duplicate ACK, its next request or its own FIN); an endpoint that really sent the A-ABORT sends its later segments at S + 10 or beyond.

**Rule logic.** Event 1: `dicom.pdu_type == 7` with `tcp.payload_len >= 10` (and `ip.src != 0`). Event 2, 0 to 10 s later: same source and destination addresses and ports as event 1, `tcp.seq_nb == tcp.seq_nb.1` and `tcp.payload_len < tcp.payload_len.1`; a retransmission of the A-ABORT has the same length and does not match. No embedded code and no tracker. The review added event 2: the original alerted on every A-ABORT at the start of a segment, although the DICOM state table (PS3.8 9.2.3) accepts an A-ABORT in every state.

**Look-alikes.** The complaint's traffic, normal aborts, no longer alerts: a transfer cancelled by the SCP or with DCMTK `--abort`, DIMSE, ACSE and SCP network timeouts, and an association with no accepted presentation context all went from 1 alert to 0, as did the stock tracker-edges check. A rejected association sends an A-ASSOCIATE-RJ, not an A-ABORT, and never alerted. Not tested: a pure ACK sent just before the sender's own A-ABORT but reordered after it on the path would alert.

**Evasions.** Measured: an injection that loses the race against the real sender, which the receiver drops as duplicate data, no longer alerts (two traces, 1 to 0 each), though no abort took place. Declared, not measured: nothing alerts when the spoofed endpoint never sends again on the connection (the receiver resets instead of closing, the injector also resets the spoofed endpoint, or the probe sees one direction only), and an injected A-ABORT that does not start its TCP segment is missed, as in the original. Only the SCU was spoofed in the lab.

**Sources.**
- Attack: https://dicom.nema.org/medical/dicom/current/output/html/part08.html — DICOM PS3.8 defines the A-ABORT PDU, its Source and Reason fields, and the state machine that accepts it in every state
- Detection: none found — searched: the run's report.md, research.md, README.md and brief.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json
- CVE: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json


## Root cause

Class: **logic / missing state** (`research.md`).
- Before any trace was written, "unexpected" was checked against PS3.8:
  - 9.3.8 (Source and Reason fields): normal aborts carry Source 0 or 2 with valid reasons, exactly like a forged one.
  - 9.2.3 (state table): a received A-ABORT maps to AA-2 or AA-3 in every state.
  - None of "abort without an association", "provider abort" or "abort in the middle of a P-DATA stream" separates normal from forged: the lab shows each one in benign traffic.
- The fork has a precedent. Rule 212 ("unexpected C-CANCEL") was disabled into `properties_all` (fork issue #27) for the same flaw.
- The only network-visible meaning of the rule's own comment is injection. The injected 10 bytes take sequence space the claimed sender never used, and that sender's stack shows it:
  - In every injection that took effect, the sender's next segments sit at the A-ABORT's own sequence number: dup ACKs, its next request, or its own late A-ABORT.
  - After every genuine abort, the sender's later segments are at the A-ABORT's end or beyond (`session-shape.txt`, part 2).

## Fix options

From `candidates.txt` (alerts of rule 214. benign7 = the 7 alerting normal-abort lab captures, edges = stock `dicom_tracker_edges`, inj_ok = 5 injections that took effect, inj_fail = 2 that were dropped):

| Option | Class | benign7 | edges | inj_ok | inj_fail | Basis | Decision |
|---|---|---|---|---|---|---|---|
| original | — | 7 | 1 | 6 | 2 | measured | — |
| A: invalid Source/Reason only | logic | 0 | 0 | 0 | 0 | predicted from bytes | rejected: an injector sends valid fields |
| B: A-ABORT before an A-ASSOCIATE-AC | state | 1 | 0 | 0 | 0 | predicted | rejected: the ACSE timeout is exactly this |
| C: PDU boundary tracker only | logic | 7 | 1 | 5 | 0 | predicted | rejected: normal aborts are at boundaries |
| D: data from the sender after its A-ABORT | logic | 0 | 1 | 4 | 2 | predicted from sequence census | rejected: misses inject_gap_pnd, alerts on failed injections |
| E: then a shorter segment at the A-ABORT's own sequence number | logic | 0 | 0 | 5 | 0 | measured (guard) | **chosen** |
| E+T: E with the tracker | logic | — | — | — | — | not built | rejected: no precision to gain, adds the tracker's blind spots |
| F: disable like 212 | tuning | 0 | 0 | 0 | 0 | predicted | fallback if E is not adopted |

How E works:
- Event 1 is the original's condition, plus at least 10 payload bytes: an A-ABORT at the start of a TCP segment.
- Event 2, within 10 s: a segment of the same direction and 4-tuple, at the same `tcp.seq_nb` and shorter than event 1's segment.
  - A retransmission of a genuine A-ABORT has the same length and does not match.
  - A genuine sender's FIN and ACKs sit at the A-ABORT's end.
- No embedded C and no tracker.

## Checks

| Check | Evidence | Observed | Status |
|---|---|---|---|
| Report valid | `feedback-validation.txt` | `RESULT VALID (4 warning(s))` | PASS |
| Original unchanged | `rules/214.detect_unexpected_abort.upstream.xml` vs the test bed's file at `1f4a603` | identical (`cmp`) | PASS |
| Compile | `recall-guard.txt` | original built; fixed built with `-Werror` | PASS |
| Reported false positive | `recall-guard.txt`, 7 lab normal aborts + stock tracker_edges | each 1 → 0 | PASS |
| Other benign | `recall-guard.txt`, 6 lab + 1 stock | 0 → 0 | PASS |
| Other rules' DICOM traffic | `recall-guard.txt`, 7 `--silent` stock checks | 0 → 0 | PASS |
| Recall, injections that took effect | `recall-guard.txt`, 4 traces | 1 → 1 each | PASS |
| Recall, inject_gap_pnd | `--expect-attack 1` with reason | 2 → 1 | PASS recall, FAIL expect (`ALERTS_REDUCED`) |
| Failed injections | `--evasion-attack`, 2 traces | 1 → 0 each (`RECALL_LOSS`) | FAIL |
| Known evasions | 3 `--known-evasion` | `KNOWN_EVASION` | FAIL |
| Memory | `recall-guard.txt` | `PASS valgrind  29 run(s) clean` | PASS |
| Recall guard verdict | `recall-guard.txt` | `VERDICT PARTIAL (ALERTS_REDUCED, RECALL_LOSS, KNOWN_EVASION)` | PARTIAL |
| Regression, other rules | `regression-diff.txt` | 97 checks in both snapshots; no other rule's line changed | PASS |
| Regression, rule 214 | `regression-diff.txt` | `dicom_tracker_edges` (benign) 1 → 0; `VERDICT COMPLETE` | COMPLETE |
| Bundle | `check_bundle.sh --deny-file <agent-built deny file>` | `RESULT CLEAN` | PASS |

## Results per trace

From `recall-guard.txt`. Before = original rule, after = fixed rule.

| Label | Kind | Before | After |
|---|---|---|---|
| lab_inject_idle | attack | 1 | 1 |
| lab_inject_idle_nots | attack | 1 | 1 |
| crafted_inject_idle_nots_pad60 | attack | 1 | 1 |
| lab_inject_idle_dcmscp | attack | 1 | 1 |
| lab_inject_gap_pnd | attack | 2 | 1 |
| lab_inject_gap_dcmtk | evasion | 1 | 0 |
| lab_inject_gap_pnd_nots | evasion | 1 | 0 |
| lab_release_pnd | benign | 0 | 0 |
| lab_cancel_scu_pnd | benign | 0 | 0 |
| lab_cancel_scp_pnd | benign | 1 | 0 |
| lab_abort_end_dcmtk | benign | 1 | 0 |
| lab_timeout_dimse_dcmtk | benign | 1 | 0 |
| lab_timeout_dimse_pnd | benign | 1 | 0 |
| lab_timeout_scp_idle_pnd | benign | 1 | 0 |
| lab_timeout_acse_dcmtk | benign | 0 | 0 |
| lab_timeout_acse_pnd | benign | 1 | 0 |
| lab_reject_dcmtk | benign | 0 | 0 |
| lab_reject_pnd | benign | 0 | 0 |
| lab_nocontext_dcmtk | benign | 0 | 0 |
| lab_nocontext_pnd | benign | 1 | 0 |
| stock_dicom_tracker_edges | benign | 1 | 0 |
| stock_dicom_segmenting_benign | benign | 0 | 0 |
| stock_dicom_dcmtk_benign_attacks | silent | 0 | 0 |
| stock_dicom_pynetdicom_benign_attacks | silent | 0 | 0 |
| stock_dicom_segmenting_attacks | silent | 0 | 0 |
| stock_dicom_parallel_associations | silent | 0 | 0 |
| stock_dicom_parallel_sources | silent | 0 | 0 |
| stock_dicom_rate_windows | silent | 0 | 0 |
| stock_220.dicom_association_flood | silent | 0 | 0 |

## Regression on the stock checks

`regression-diff.txt`: `VERDICT COMPLETE`. No alert line of any other rule changed. Rule 214 alerts on one stock check, `dicom_tracker_edges`, classed benign in `regression-classes.txt` (1 → 0).

    EXPECT check/expect/dicom_tracker_edges.csv

That expect file is empty and its `.opt` excludes 214, so `make check` does not change. The line only records that the snapshot without `.opt` lost one 214 alert.

Companion changes an upstream PR would carry:
- the same file in `rules/properties_all/`;
- a check pcap and expect file with a 214 attack, for example from the lab's injection cases. Today no check runs 214 at all.

## Limits and assumptions

- **ALERTS_REDUCED.** On `lab_inject_gap_pnd` the original alerts twice. The second alert is the real SCU's own A-ABORT, sent 30 s after the injection at the same sequence number when its DIMSE timeout fired. The fixed rule alerts once, on the injection.
- **RECALL_LOSS on failed injections.** On `lab_inject_gap_dcmtk` and `lab_inject_gap_pnd_nots` the injector was too late: the real sender had already used that sequence number. The receiver dropped the A-ABORT as duplicate data and the session went on. The original alerted on these attempts; the fixed rule does not. The receiver never saw an A-ABORT, so this is a lost sighting of an attempt, not of an abort.
- **KNOWN_EVASION.** The fix does not see:
  - a spoofed endpoint that never sends again on the connection. That happens when the victim resets instead of closing, when the injector also resets the spoofed endpoint, or when the probe sees only one direction;
  - an injected A-ABORT that does not start its TCP segment (unchanged from the original).
- **Precision risk, not measured.** A pure ACK that the sender sent just before its own A-ABORT, and that the path reorders after it, alerts.
- **Coverage.** Only the SCU was spoofed. The victims were a pynetdicom 2.1.1 SCP and a DCMTK 3.6.7 `storescp`, and both close with FIN.
  - Padded 60-byte ACKs were tested on a crafted edit only: a veth does not pad.
  - The "rejected association" case of the complaint has no A-ABORT to fix (0 → 0).
- **Traces.** No field data. Every trace is a lab capture, a stock check pcap, or a crafted edit, each labelled in `traces.md`.
- **Bundle check.** `check_bundle.sh` ran with a deny file built by the agent, not by the operator.

## Decision

Adopt the fixed rule `rules/214.detect_unexpected_abort.xml`.

It replaces the superseded original `rules/214.detect_unexpected_abort.upstream.xml`. Its property id and file name are the same.

If injection detection is not wanted, the fallback is the rule 212 treatment: move 214 to `rules/properties_all` only. Keeping the original as is would keep alerting on every normal abort.

Questions the unattended run answered with the recommended choice are in `brief.md`.
