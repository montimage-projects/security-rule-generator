# Rule 229 — PDV/PDU length mismatch in DICOM P-DATA-TF: PARTIAL

Rule 229 checks that a single-PDV P-DATA-TF has a PDU length of exactly PDV length + 4. It is meant to catch a tampered PDV length. It also alerted on large benign C-STOREs. mmt-dpi reads a PDU header at the start of every TCP segment, so pixel data that begins a segment with 04H reads as a P-DATA-TF with a nonsense PDV length.

The fixed rule gets the PDU boundary tracker that the fork's other DICOM rules already use. It checks the lengths only on a segment that starts at a real PDU boundary. On two lab captures of 33.6 MB of C-STOREs each, the false alerts drop from 111 → 0 (DCMTK) and 83 → 0 (pynetdicom). The three crafted attacks keep all their alerts (3, 1, 1).

The result is PARTIAL:
- a legal P-DATA-TF with several PDV items still alerts (2 → 2, out of scope here);
- the fix inherits two tracker blind spots that the original did not have, each shown on a crafted trace (1 → 0).

## What was reported

The report is fork issue #28, a field report quoted as data in `feedback.json`. It says rules 207, 210, 215 and 229 "read a PDU header at offset 0 of every segment. They alert on every large C-STORE, because pixel data at a segment start reads as a header". For rule 229 it gives 370 alerts on the medium benign capture and 4440 on the big one of the fork PR #15 review. Its proposed change is the PDU tracker of `check/gen/dicom/blocks/pdu_track.c`. This run covers rule 229 only.

Evidence ladder (`research.md`):

| Rung | Result |
|---|---|
| 1. Report data | 370 / 4440 benign alerts. The captures and their stress generator are not in the repository (fork issue #30), so these counts could not be replayed. |
| 2. Shipped traces | none |
| 3. Lab captures | **Reproduced.** In the test bed's own DICOM lab (not cyberlab, which has no DICOM lab), 4 large C-STOREs with noise pixel data give 111 alerts (DCMTK storescu) and 83 (pynetdicom). These equal the counts of segments that start with pixel bytes that read as a mismatching P-DATA-TF header (`session-shape.txt`). |
| 4. Stock checks | 0 alerts on all nine DICOM checks, even without the `-x ...229` lists of the `.opt` files. These lists hid nothing: no stock capture starts a segment with P-DATA-TF-shaped data, and none holds a 229 attack. |

## How the attack works and how the rule detects it (added on 2026-11-27, after the run)

_Added for [#62](https://github.com/montimage-projects/security-rule-generator/issues/62), after the run: written from the rule files and this report, with sources limited to those already recorded in the repository. Each rule file gained a matching `Attack:` / `Signal:` / `Sources:` header comment; no rule logic changed._

### Rule 229 — DICOM PDV/PDU length tampering in P-DATA-TF

**Attack.** A DICOM peer sends a P-DATA-TF PDU (type 04H) whose PDV item length field does not agree with the PDU length, for example a PDV length set to an arbitrary value such as 50 (the case the rule's comment calls fuzz rule 38). The two fields describe the same bytes, so the PDU is malformed; a receiver that trusts one length over the other parses it inconsistently. What a given DICOM stack does with such a PDU was not tested in this review.

**Signal.** DICOM upper layer over TCP, either direction: a segment that starts at a real PDU boundary, holds a P-DATA-TF header (`dicom.pdu_type == 4`), and has `dicom.pdu_len != dicom.pdv_length + 4` (the 4 extra bytes are the PDV item length field). Distinctive because in a single-PDV P-DATA-TF the two lengths are tied by the standard (PS3.8), so a conforming stack never sends a mismatch.

**Rule logic.** A single event: `em_is_dicom()` on the protocol hierarchy, then `em_pdu_at_boundary()`, the fork's PDU boundary tracker (spliced from `pdu_track.c`), which follows the PDU lengths of each direction and says whether this segment starts a PDU, then `dicom.pdu_type == 4` and `em_check_pdv_pdu_mismatch(dicom.pdu_len, dicom.pdv_length) == 1`. `#is_exist(...) >= 0` around the three `dicom.*` attributes makes the event run on every payload segment, so the tracker sees them all. The review added the tracker: mmt-dpi reads a PDU header at offset 0 of every segment, so the original alerted on pixel data that began a segment with 04H.

**Look-alikes.** The complaint's traffic, large benign C-STOREs whose pixel data starts a segment with 04H, no longer alerts: 111 to 0 (DCMTK) and 83 to 0 (pynetdicom) on lab captures, and 81 and 41 to 0 on crafted variants. A legal P-DATA-TF that carries several PDV items (a command and its data set in one PDU, PS3.8 9.3.5) still alerts, because its PDU length is the sum of the items (crafted trace, 2 to 2). The 370 and 4440 alerts of the field report were not replayed, as those captures are not available.

**Evasions.** Measured, both new with the tracker: an A-ASSOCIATE whose first segment is shorter than 99 bytes blinds the direction for the whole association (1 to 0), and a lost or unseen segment holding a PDU header blinds the direction until the next A-ASSOCIATE in a segment of its own (1 to 0). Not tested: a tampered P-DATA-TF whose header is split across segments, or that starts inside a segment after another PDU, is not seen, since mmt-dpi gives `dicom.*` only at offset 0. Recall rests on crafted attacks only.

**Sources.**
- Attack: https://dicom.nema.org/medical/dicom/current/output/html/part08.html — DICOM PS3.8 defines the P-DATA-TF PDU, its PDV items and their lengths, which the rule compares
- Detection: none found — searched: the run's report.md, research.md, README.md and brief.md, landing-page/data/attack-references.json

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json
- CVE: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json


## Root cause

Class: **logic / missing state** (guard `--fix-class state`).

The original's condition is evaluated on `dicom.*` attributes, which mmt-dpi takes from offset 0 of every segment of a DICOM flow (`src/mmt_dicom/dicom.c`, MMT-DPI 1.10.2). The rule keeps no record of where the PDUs of the stream begin. A body segment whose first byte is 04H gives `pdu_type == 4` with random lengths, which almost never match. The rate is about 1 in 256 body segments with uniform pixel data.

## Fix options

`candidates.txt` has the full counts.

| Option | Lab false positives (D / P) | Crafted attacks (A1 / A2 / A3) | Decision |
|---|---|---|---|
| A — gate on the PDU boundary tracker (`em_pdu_at_boundary`, rule 219's pattern) | 111 → 0 / 83 → 0 | 3 / 1 / 1 kept | **chosen** (the change of issue #28) |
| B — no tracker, flag only a PDV longer than its PDU | 111 → 51 / 83 → 40 | 3 → 1 / 1 → 0 / 1 → 0 | rejected: keeps half the false positives, misses fuzz rule 38 itself |
| C — no tracker, flag only a 12-byte segment (DCMTK's header segment) | 111 → 0 / 83 → 0 | 3 / 1 / 1 → 0 | rejected: tied to one sender's segmenting, so a PDU sent whole in one segment is missed |
| D — A plus a PDV-item walk (multi-PDV) | not built | — | out of scope: one complaint per run |

The fixed rule has the following parts:
- the tracker block, spliced verbatim from `blocks/pdu_track.c`;
- `pdu_track_bad` returning 0;
- the expression `em_is_dicom` → `em_pdu_at_boundary(...) == 1` → `dicom.pdu_type == 4` → the original's unchanged mismatch function. With `&&` in this order, the tracker runs before the type test and sees every segment;
- `#is_exist(...) >= 0` around `dicom.pdu_type`, `dicom.pdu_len` and `dicom.pdv_length`. This takes them out of the presence filter, so the event runs on every payload segment of the flow, as the tracker needs.

The rule's comment now names the tracker's blind spots and the multi-PDV false positive.

## Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| Report is valid | `validate_feedback.py` (`feedback-validation.txt`) | `RESULT VALID (3 warning(s))`, all `MISSING_EVIDENCE` | PASS |
| Original matches the test bed | `cmp` with the fork's file at `1f4a603` | identical (mirror in `rules/properties_all/` too) | PASS |
| Compile (-Werror) | `recall-guard.txt` | `fixed rule 229 built with -Werror` | PASS |
| Tracker block verbatim | extract-and-diff against `blocks/pdu_track.c`; `check/dicom-blocks.sh` on a throw-away copy with 229 added to `TRACK` | no difference; blocks check passes (exit 0), and a planted drift in 229's copy fails it (exit 1) | PASS |
| False positive reproduced and removed | `recall-guard.txt`, four benign traces | 111 → 0, 83 → 0, 81 → 0, 41 → 0 | PASS |
| Multi-PDV P-DATA-TF | `recall-guard.txt`, `multi-pdv-pdata` | 2 → 2 (`FP_REMAINS`) | PARTIAL |
| Recall | `recall-guard.txt`, three crafted attacks | 3 → 3, 1 → 1, 1 → 1 | PASS |
| Known evasions | `recall-guard.txt`, two crafted evasion traces | 1 → 0, 1 → 0 (`RECALL_LOSS` on evasion traces, `KNOWN_EVASION`) | PARTIAL |
| Other DICOM rules' traffic | `recall-guard.txt`, seven `--silent` stock captures | 0 → 0 on each | PASS |
| Memory errors | `recall-guard.txt` | `PASS valgrind  19 run(s) clean` | PASS |
| Guard verdict | `recall-guard.txt` | `VERDICT PARTIAL (RECALL_LOSS, FP_REMAINS, KNOWN_EVASION)` | PARTIAL |
| Regression, other rules | `regression-diff.txt` | 97 checks in both snapshots; no alert line of another rule changed | PASS |
| Regression, rule 229 | `regression-diff.txt` | 229 alerts on no stock check before or after; `VERDICT COMPLETE` | PASS |

Status = worst of the two verdicts = **PARTIAL**.

## Results per trace

Alerts of rule 229, original → fixed (`recall-guard.txt`; `traces.md` describes each trace).

| Trace label | Kind | Before | After |
|---|---|---|---|
| `pdv-tamper-dcmtk` | attack, CRAFTED | 3 | 3 |
| `pdv-tamper-after-data` | attack, CRAFTED | 1 | 1 |
| `pdv-tamper-scp-direction` | attack, CRAFTED | 1 | 1 |
| `pdv-tamper-short-assoc-segment` | evasion, CRAFTED | 1 | **0** |
| `pdv-tamper-after-lost-header` | evasion, CRAFTED | 1 | **0** |
| `lab-cstore-dcmtk-noise` | benign, lab capture | 111 | 0 |
| `lab-cstore-pynetdicom-noise` | benign, lab capture | 83 | 0 |
| `cstore-dcmtk-pdata-like-data` | benign, CRAFTED | 81 | 0 |
| `cstore-pynetdicom-pdata-like-data` | benign, CRAFTED | 41 | 0 |
| `multi-pdv-pdata` | benign, CRAFTED | 2 | **2** |
| `dicom_segmenting_benign` | benign, stock check | 0 | 0 |
| `dicom_tracker_edges` | benign, stock check | 0 | 0 |
| `dicom_segmenting_attacks` | silent, stock check | 0 | 0 |
| `dicom_dcmtk_benign_attacks` | silent, stock check | 0 | 0 |
| `dicom_pynetdicom_benign_attacks` | silent, stock check | 0 | 0 |
| `dicom_parallel_associations` | silent, stock check | 0 | 0 |
| `dicom_parallel_sources` | silent, stock check | 0 | 0 |
| `dicom_rate_windows` | silent, stock check | 0 | 0 |
| `220.dicom_association_flood` | silent, stock check | 0 | 0 |

## Regression on the stock checks

`regression-diff.txt` gives `VERDICT COMPLETE`. All 97 stock checks are in both snapshots, and no alert line of any other rule changed. Rule 229 alerts on no stock check before or after the fix, so there is no `EXPECT` line and no expected file to update. `regression-classes.txt` classes the nine DICOM checks anyway.

## Limits and assumptions

- **FP_REMAINS: several PDVs in one P-DATA-TF.** This is a known residual false positive. PS3.8 section 9.3.5 lets a P-DATA-TF carry several PDV items, and its PDU length is then the sum over the items. The single-PDV formula flags it even at a true PDU boundary. It was measured on a crafted trace (2 → 2). Neither lab stack sent one in these captures. Fixing it needs a walk of the PDV items (candidate D), which is out of this run's scope.
- **KNOWN_EVASION / RECALL_LOSS on evasion traces.** Both come from the tracker's documented limits, and both are new for rule 229:
  - **Short first segment (fork issue #29).** The tracker never follows an A-ASSOCIATE-RQ or -AC whose first segment is shorter than 99 bytes. A sender who splits it this way blinds the direction for the whole association. The original caught the tampered PDU there (1 → 0). The blind spot of issue #29 now applies to rule 229 too.
  - **Unseen header segment.** If a segment holding a PDU header is lost, reordered or not given to the rule, the direction is blind until an A-ASSOCIATE in a segment of its own (1 → 0).
- **Blind before and after (no trace).** A tampered P-DATA-TF whose header is split across segments, or that starts inside a segment after another PDU, is not seen. mmt-dpi gives `dicom.*` only at offset 0.
- **Reported counts not replayed.** The 370 and 4440 of issue #28 are report data, because their captures are not committed (#30). The lab captures reproduce the mechanism, but they are not those captures, and the rates differ: about 1 alert per 340 to 410 packets here, against about 1 per 150 in the big #15 capture (4440 alerts, about 657k packets per fork issue #30), whose content is unknown. Their pixel data is synthetic noise: real images give a different 04H rate at segment starts.
- **Recall is measured on crafted attacks only.** No stock check holds a 229 attack, and cyberlab has no DICOM lab.
- **Requires mmt-dpi 1.9.0 or later**, as for every tracker rule. Measured with MMT-DPI 1.10.2.
- **Deny file.** `check_bundle.sh` ran with a deny file built by the agent for this run, outside the repository.

## Decision

Adopt the fixed rule. It removes the reported offset-0 false positive, keeps every crafted attack, and changes no other rule. It also moves 229 onto the same tracker and the same documented blind spots as the 11 other DICOM tracker rules. The original `rules/229.detect_pdv_pdu_length_mismatch.upstream.xml` is superseded by the fixed file.

An upstream PR would also carry these changes (`research.md`):
- add 229 to `TRACK` in `check/dicom-blocks.sh`;
- copy the fixed rule into `rules/properties_all/`;
- drop 229 from the six `check/pcap/dicom_*.opt` `-x` lists;
- add a rule-229 attack case to `check/gen/dicom/dicom_pcaps.py`.

Follow-ups:
- the multi-PDV walk (a separate run);
- issue #29's fix, which lifts the short-first-segment blind spot for all tracker rules at once.
