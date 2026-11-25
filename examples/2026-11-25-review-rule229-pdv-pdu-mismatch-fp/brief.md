# Brief: rule 229 review (unattended run)

- **Rule:** 229, `rules/229.detect_pdv_pdu_length_mismatch.xml`. Origin `fork`: github.com/montimage-projects/mmt-security at `1f4a603`.
- **Complaint:** false positive, from a field report (fork issue #28, quoted as data in `feedback.json`). The rule reads the PDU type and lengths at offset 0 of every TCP segment, without the PDU tracker. Pixel data of a large C-STORE that starts a segment with 04H therefore reads as a P-DATA-TF. Measured in the fork PR #15 review: 370 alerts (medium capture) and 4440 (big capture), all on benign traffic.
- **Scope:** this one complaint, the offset-0 false positive. The fix is the one the issue proposes: the PDU boundary tracker that the other DICOM rules use. The multi-PDV false positive (PS3.8 9.3.5) is measured but not fixed.
- **Traffic:**
  - the stock DICOM check captures of the test bed;
  - two lab captures from the test bed's own DICOM lab, since cyberlab has no DICOM lab;
  - crafted scapy traces made through the `check/gen/dicom` helpers. Every one is labelled CRAFTED in `traces.md`.
- **Mode:** unattended. Questions and the answers taken are logged below.

## Questions (unattended: recommended answer taken)

1. The #28 counts come from captures that are not committed (fork issue #30). New lab captures of large C-STOREs stand in for them, and 370/4440 are quoted as report data only.
2. The multi-PDV false positive is measured as an extra benign trace (2 → 2) and named in the rule's comment. It is not fixed in this run.
3. The test bed is not changed: no `TRACK` entry, no `properties_all` mirror, no `.opt` edit. These are listed as the upstream PR's companion changes. The blocks check was run once on a throw-away copy.
4. Rule 229 alerts on no stock check, so the nine DICOM checks are classed anyway, with a note.
5. Recall is measured on crafted attacks, labelled CRAFTED, because no stock check or lab holds a rule-229 attack.
