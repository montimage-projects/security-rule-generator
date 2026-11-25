# Review of rule 229 (DICOM PDV/PDU length mismatch): PARTIAL

Rule 229 flagged large, ordinary DICOM C-STOREs. mmt-dpi reads a PDU header at the start of every TCP segment, so image bytes that happen to start a segment with 04H look like a broken P-DATA-TF. The fixed rule follows the PDU boundaries of each connection with the PDU boundary tracker that the fork's other DICOM rules use, and checks lengths only at real boundaries.

| | Original | Fixed |
|---|---|---|
| Lab C-STOREs, DCMTK (33.6 MB) | 111 alerts | 0 |
| Lab C-STOREs, pynetdicom (33.6 MB) | 83 alerts | 0 |
| Crafted tampered P-DATA-TF (3 traces) | 3, 1, 1 | 3, 1, 1 |
| Crafted multi-PDV P-DATA-TF (legal) | 2 | 2 (known false positive) |
| Crafted evasions (short first association segment, lost header segment) | 1, 1 | 0, 0 (known evasions) |
| Other rules on the 97 stock checks | | unchanged |

The result is PARTIAL because of the multi-PDV false positive and the two tracker blind spots, which are declared, not hidden.

`report.md` has the full review. `traces.md` describes the traces; no capture is in the bundle.

- Fixed rule: `rules/229.detect_pdv_pdu_length_mismatch.xml`
- Original, superseded: `rules/229.detect_pdv_pdu_length_mismatch.upstream.xml`
