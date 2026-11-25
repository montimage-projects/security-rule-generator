# Research: rule 229 (DICOM PDV length / PDU length mismatch)

## Baseline

- Origin `fork`: github.com/montimage-projects/mmt-security at `1f4a603`, file `rules/229.detect_pdv_pdu_length_mismatch.xml`. The test bed is a fresh clone of that commit.
- The test-bed file that defines `property_id="229"` is that file. `cmp` with the audited original gives **identical**, and its `rules/properties_all/` mirror is identical too.
- The original flags `(ip.src != 0) && (dicom.pdu_type == 4) && (pdu_len != pdv_length + 4)`. It has no embedded state: it reads `dicom.*`, which mmt-dpi extracts at offset 0 of each TCP segment.

## How mmt-dpi gives the attributes (MMT-DPI 1.10.2, a84a6050, `src/mmt_dicom/dicom.c`)

- `mmt_check_dicom_tcp` classifies a flow as DICOM only on an A-ASSOCIATE-RQ/AC at a segment start. The later segments of the flow ride that session.
- `_extraction_att` then reads a PDU header at `dicom_offset`, which is the start of the TCP payload of **every** segment of the flow. `mmt_check_dicom` accepts type 4 (P-DATA-TF) when the PDU length is at least 6 and at least 10 bytes are captured. `dicom.pdv_length` is the 4 bytes at offset 6.
- So any segment inside a PDU body whose first byte is 04H (with a length of 6 or more, nearly always) gives `dicom.pdu_type == 4` and arbitrary `pdu_len` and `pdv_length`. The two match by chance only.

## Reproduction (evidence ladder)

1. **Report data** (rung 1). Fork issue #28 measured 370 alerts on the medium benign capture and 4440 on the big one of the fork PR #15 review. Those captures and their stress generator are not committed (fork issue #30), so the run cannot replay them.
2. **Shipped traces** (rung 2). The report ships none.
3. **Lab captures** (rung 3). These come from the test bed's own DICOM lab (`check/gen/dicom/lab`), run under private names on 10.229.0.0/24, not from cyberlab, which has no DICOM lab. Each capture holds a C-ECHO, then 4 C-STOREs of 2048 x 2048 16-bit CT images, with seeded uniform-noise pixel data, to the pynetdicom 2.1.1 SCP:
   - DCMTK 3.6.7 storescu: the original gives **111** alerts.
   - pynetdicom 2.1.1: the original gives **83** alerts.
   A scan of the captures (`seg04.py`, a run helper) finds 181 and 570 segments starting with an accepted P-DATA-TF header. Of these, exactly 111 and 83 have `pdu_len != pdv_len + 4`, which equals the alert counts. The other 70 and 487 are real PDU headers at segment starts: DCMTK sends its 12-byte PDU+PDV header in a segment of its own, and pynetdicom writes one PDU per send. Every alert is pixel data read as a header. The mechanism of #28 is reproduced, and the rate scales with transfer size: about one alert per 300 to 400 KB of C-STORE data here.
4. **Stock checks** (rung 4). The original, run alone with no `-x` list, gives **0** on all nine DICOM checks, `dicom_segmenting_benign` included. Their crafted data headers are of types 0, 1, 5 and 9. None starts a segment with a P-DATA-TF-shaped header, so the `-x ...229` lists of the six `check/pcap/dicom_*.opt` files hid nothing on these traces. No stock check holds a rule-229 attack (0 on `dicom_segmenting_attacks` and both `*_benign_attacks`), so the stock suite says nothing about 229's recall.

## Root cause

Class: **logic / missing state**. The rule reads a PDU header at every segment start instead of at the PDU boundaries of the stream. It needs the per-direction PDU boundary state that the 11 tracker rules of the fork keep (`check/gen/dicom/blocks/pdu_track.c`). The guard's `--fix-class` is `state`, since the fix gates the condition on a state that the tracker keeps.

## Fix

This is the change issue #28 proposes. Rule 219's pattern is copied: `#em_is_dicom` first, then `#em_pdu_at_boundary(...) == 1`, then `dicom.pdu_type == 4` and the unchanged mismatch function.
- The tracker block is spliced verbatim, and an extract-and-diff against `blocks/pdu_track.c` is empty.
- `pdu_track_bad` returns 0, since the rule reads only `PDU_AT_BOUNDARY`.
- `dicom.pdu_type`, `dicom.pdu_len` and `dicom.pdv_length` are wrapped in `#is_exist(...) >= 0`, which takes them out of mmt-security's presence filter (`src/lib/gen_code.c`, `_get_excluded_proto_atts`). The event, and so the tracker, then runs on every payload segment of the flow, not only on those mmt-dpi parsed as a P-DATA-TF. Without this the tracker would never see the body segments.
- The tracker call comes before the `pdu_type == 4` test, so `&&` short-circuiting never skips it.

## Secondary concern (not fixed): several PDVs in one P-DATA-TF

PS3.8 section 9.3.5 lets a P-DATA-TF carry several PDV items. Its PDU length is then the sum of (4 + PDV length) over the items, so `pdu_len == pdv_len + 4` flags a legal PDU even at a true boundary. A crafted trace with two such PDUs, a C-STORE-RQ command plus its data set and a C-FIND-RQ command plus its identifier, gives 2 alerts before and 2 after (FP_REMAINS). Neither lab stack produced one: DCMTK and pynetdicom send one PDV per P-DATA-TF here. The fix for this is a walk of the PDV items, comparing the sum with the PDU length. It is left for a separate run.

## Known evasions of the fix (tracker limits, fork issue #29 and the block's Limits comment)

- **A-ASSOCIATE first segment under 99 bytes** (#29): the direction is never followed. Crafted trace, RQ split 98 + rest, then a tampered P-DATA-TF: 1 alert before, 0 after.
- **A lost or unseen segment holding a PDU header**: the direction is blind until an A-ASSOCIATE in a segment of its own. Crafted trace: 1 alert before, 0 after.
- **A header split across segments, or a P-DATA-TF that starts inside a segment**: mmt-dpi reads `dicom.*` only at offset 0, so the original and the fixed rule are both blind. No trace was made for this.

## Stock checks

None of the 97 stock checks carries a rule-229 alert before or after the fix (`regression-diff.txt`). `regression-classes.txt` classes the nine DICOM checks anyway, from `check/gen/dicom/README.md`:
- `dicom_segmenting_benign` and `dicom_tracker_edges` are benign: their expected files are empty.
- The seven others carry attacks of other DICOM rules: attack.

## Companion changes an upstream PR would carry (not made in the test bed)

- Add 229 to `TRACK` in `check/dicom-blocks.sh`, and copy the fixed rule into `rules/properties_all/`. Checked on a throw-away copy of the test bed: the blocks check passes, and a planted drift in 229's copy makes it fail.
- Drop 229 from the `-x` lists of the six `check/pcap/dicom_*.opt` files. This changes no expected file today, since 229 is silent there.
- Add a rule-229 attack case to `check/gen/dicom/dicom_pcaps.py`, for example the `pdv-tamper-after-data` shape, so the suite measures 229's recall.
- The comment block of `pdu_track.c` lists the rules that hold a copy. It is not edited here, because the block must stay verbatim. The PR edits it in `blocks/` and runs `--write`.
