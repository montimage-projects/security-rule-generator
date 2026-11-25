# Research: rule 214 (unexpected DICOM A-ABORT), false positive

## Baseline

- Origin `fork`: github.com/montimage-projects/mmt-security at `1f4a603`, file `rules/214.detect_unexpected_abort.xml`. A fresh clone of the fork is the test bed. The audited original and the test bed's file are **identical** (`cmp`). The `rules/properties_all/` mirror is identical too.
- The rule has one event, `(ip.src != 0) && (dicom.pdu_type == 7)`. Its comment reads "Detect A-ABORT PDU (type 7) which may indicate abort injection attack". Its description reads "Detect unexpected DICOM A-ABORT PDU". It was added in fork commit `0a8e010` ("add more detection rules"), with no test and no rationale beyond that comment.
- mmt-dpi 1.10.2 (`dicom.h`) exports `pdu_type` and `pdu_len` for an A-ABORT. It does not export the A-ABORT's Source or Reason/Diag bytes. mmt-dpi reads `dicom.pdu_type` at the start of every TCP segment only.
- In `make check`, every DICOM check's `check/pcap/*.opt` excludes 214 (`-x ...,214,...`), and no expect file lists 214. The rule has no upstream-measured recall at all. `regression_snapshot.sh` ignores the `.opt` files, so it shows 214's single stock alert: `dicom_tracker_edges`, 1.

## What "unexpected" can mean (pinned down before any attack trace)

- **PS3.8 9.3.8 (A-ABORT PDU).** Type 07H, reserved byte, PDU-length 00000004H, two reserved bytes, then Source (0 = service-user, 1 = reserved, 2 = service-provider) and Reason/Diag. Reason/Diag is significant only for Source 2: 0 not specified, 1 unrecognized PDU, 2 unexpected PDU, 4 unrecognized PDU parameter, 5 unexpected PDU parameter, 6 invalid PDU parameter value.
- **PS3.8 9.2.3 (state transition table).**
  - Event "A-ABORT PDU received on open transport connection" maps to AA-2 or AA-3, then Sta1, in every state from Sta2 to Sta13. No state answers it with AA-8 ("unexpected PDU").
  - "A-ABORT Request primitive" maps to AA-1 (send the A-ABORT, then Sta13) in Sta3 to Sta12. A sender in Sta13 sends no more PDUs.
  - So a received A-ABORT is never unexpected in protocol terms. It is the normal way to end an association that cannot be released.
- **Ruled-out meanings, each checked against the lab captures (`traces.md`).**
  - *Abort before or without an association.* pynetdicom's ACSE timeout sends an A-ABORT after its A-ASSOCIATE-RQ, with no A-ASSOCIATE-AC: benign (`lab_timeout_acse_pnd`).
  - *Provider abort (Source 2).* pynetdicom sends Source 2, Reason 0 when no presentation context is accepted: benign (`lab_nocontext_pnd`).
  - *Abort in the middle of a P-DATA stream.* The SCP that cancels a C-STORE it is receiving does exactly this: benign (`lab_cancel_scp_pnd`).
  - *Field values.* Every A-ABORT seen, benign or injected, carries Source 0 or 2 and a valid reason. An injector sends `00 00` like a real user, so a field check separates nothing.
- **Precedent in the fork.** Rule 212 ("unexpected C-CANCEL") was disabled into `rules/properties_all` only (fork issue #27). It alerted on every normal C-CANCEL, because "unexpected" needs per-association state the rule did not keep. Rule 214 has the same shape.
- **The meaning kept.** The rule's comment names abort injection: an A-ABORT that the endpoint it claims to come from never sent. That meaning is network-observable. The injector writes the PDU at the sender's next sequence number S, and the receiver acknowledges S + 10. The real sender's stack never sent those bytes, so its next segment is still at S: RFC 9293 3.10.7.4 says an ACK of unsent data gets an ACK at SND.NXT. An endpoint that did send the A-ABORT sends its later segments at S + 10 or beyond.

## Reproduction (evidence ladder)

| Rung | Result |
|---|---|
| 1. Report | One sentence, no counts, no traces (`feedback.json`). |
| 2. Shipped traces | None. |
| 3. Lab captures | Reproduced. The original gives one alert on each of 7 of the 13 benign lab captures, all normal aborts: `lab_cancel_scp_pnd`, `lab_abort_end_dcmtk`, `lab_timeout_dimse_dcmtk`, `lab_timeout_dimse_pnd`, `lab_timeout_scp_idle_pnd`, `lab_timeout_acse_pnd`, `lab_nocontext_pnd`. The other 6 hold no A-ABORT at a segment start. |
| 4. Stock checks | 1 alert, on `dicom_tracker_edges`. Frame 178 there is a well-formed `07 00 00000004 00 00 00 00` that ends a crafted association before a TIME_WAIT reuse. No stock check holds a 214 attack. |

What the complaint's three cases give:

- **Cancelled transfer.** Reproduced when the SCP cancels (1 alert). When a pynetdicom SCU calls `abort()` during a C-STORE, the A-ABORT is queued behind the dataset. It leaves in the same segment as the last P-DATA bytes, not at a segment start, so the original does not see it (0, not reproduced). DCMTK `storescu --abort` reproduces (1).
- **SCU/SCP timeout.** The DIMSE timeout reproduces with DCMTK and with pynetdicom (1 each), and so does the SCP network timeout (1). The ACSE timeout reproduces with pynetdicom (1). DCMTK 3.6.7 drops the connection with no A-ABORT (0, nothing to reproduce).
- **Rejected association.** An A-ASSOCIATE-RJ only, with DCMTK and with pynetdicom: no A-ABORT on the wire, 0 alerts, **not reproduced**. "Accepted with no presentation context" is a different case and is measured separately: pynetdicom aborts (1 alert), DCMTK 3.6.7 does not (0).

## Root cause

Class: **logic / missing state**. The rule fires on the right field (`pdu_type == 7`), but on every A-ABORT. It has no condition for "unexpected", and no packet-level condition can supply one, because the state table makes every A-ABORT legal. The missing state is cross-packet: what the claimed sender's TCP stack does after the A-ABORT.

Secondary point (not the fix): the rule is not tracker-gated. A data segment that starts `07 00 00 00 00 04` reads as an A-ABORT. The fixed rule removes that false positive as a side effect, without the tracker: its second event needs a shorter segment from the same sender at the same sequence number, and data never produces one.

## Evidence for the discriminator

`after_abort` census: for each A-ABORT at a segment start, the later segments of the same direction, given as seq + len minus the A-ABORT's end. Measured with tshark on every lab capture and on `dicom_tracker_edges`.

| Trace | Later segments of the A-ABORT's sender |
|---|---|
| every genuine abort that starts a segment (7 lab captures and the stock `dicom_tracker_edges`) | all at 0 or more (FIN, ACKs, RST at +1, a 4-tuple reuse SYN at +65538) |
| `lab_inject_idle`, `lab_inject_idle_nots`, `lab_inject_idle_dcmscp` (injection took effect) | dup ACKs at -10, then the SCU's own next C-ECHO-RQ at the injected sequence number |
| `lab_inject_gap_pnd` (injection took effect) | 7 dup ACKs at -10, then the SCU's own A-ABORT at the same sequence number, 30 s later |
| `lab_inject_gap_dcmtk`, `lab_inject_gap_pnd_nots` (injection lost the race, dropped by the receiver as duplicate data) | the real data had already used that sequence number; later data at +600 and more |

Precision risk, not measured: a pure ACK that the sender sent before its own A-ABORT and that the path reorders after it alerts.

## Pure ACKs reach the rule

Event 2 matches on 66-byte pure ACKs (TCP timestamps on) and on 54-byte ones (timestamps off on the SCU). It also matches on the same capture with every short frame padded to 60 bytes (crafted edit, `crafted_inject_idle_nots_pad60`), as a physical NIC pads them. A veth does not pad.
