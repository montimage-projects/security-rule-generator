# Brief: rule 214 review (unattended run)

- **Rule:** 214, `rules/214.detect_unexpected_abort.xml`. Origin `fork`: github.com/montimage-projects/mmt-security at `1f4a603`.
- **Complaint:** a false positive, lab reproduction. Quoted as data in `feedback.json`: "rule 214 (unexpected A-ABORT) alerts on every A-ABORT, including normal ones: a cancelled transfer, an SCU/SCP timeout, a rejected association."
- **Hypothesis from the triage (tested, not assumed):** the rule has no state, direction or abort-source/reason check, so "unexpected" is not implemented. Secondary point: it is not tracker-gated.
- **Scope:** one complaint, one fix. "Unexpected" was pinned down first, from PS3.8 and from the rule's own comment ("may indicate abort injection attack"). Then the fix: the claimed sender's TCP sequence numbers show that it never sent the A-ABORT.
- **Traffic:**
  - the stock DICOM check pcaps of the test bed;
  - lab captures from this run's own DCMTK 3.6.7 / pynetdicom 2.1.1 lab. It was built from the test bed's `check/gen/dicom/lab` recipe, because cyberlab has no DICOM lab;
  - live injections in that lab, where only the injected packet is crafted;
  - one crafted edit, which pads a lab capture's short frames to 60 bytes.
  - `traces.md` labels every one.
- **Mode:** unattended. Questions and the answers taken are below.

## Questions (unattended: recommended answer taken)

1. What does "unexpected" mean for rule 214? The answer taken comes from the rule's own comment: an A-ABORT that the endpoint it claims to come from did not send (abort injection). PS3.8 9.2.3 accepts a received A-ABORT in every state, so "unexpected" has no protocol-state meaning.
2. The complaint's "rejected association" case puts no A-ABORT on the wire (A-ASSOCIATE-RJ only, with DCMTK 3.6.7 and with pynetdicom 2.1.1). Is another case substituted for it? No. It is reported as not reproduced (0 alerts before and after). "Accepted with no presentation context" is measured as a separate case.
3. cyberlab has no DICOM lab. The lab was built from the test bed's own recipe, with this run's own image, network (10.214.0.0/24) and container names. cyberlab was acquired and released, but not used for traffic.
4. Add the PDU boundary tracker (the triage's secondary point)? No. The fixed rule needs a second event from the same sender at the same sequence number, and data bytes that read as an A-ABORT never produce one. One complaint, one fix.
5. Change the test bed (the `properties_all` mirror, `check/expect`, `.opt`)? No. These are listed as companion changes for an upstream PR. No commit, push or PR.
