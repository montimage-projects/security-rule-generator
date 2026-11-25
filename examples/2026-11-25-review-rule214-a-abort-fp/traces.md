# Traces of the rule 214 review

No capture is stored in this bundle. Each trace is described in words. Labels match `recall-guard.txt`.

## Where they come from

- **Stock check pcaps (rung 4).** These are the test bed's own `check/pcap/dicom_*` and `220.dicom_association_flood` files at fork commit `1f4a603`. Most are crafted with scapy by the fork's `check/gen/dicom/dicom_pcaps.py`. The two `*_benign_attacks` files are fork lab sessions merged with crafted attacks.
- **Lab captures (rung 3).** cyberlab has no DICOM lab: it was acquired and released for this run but not used for traffic. This run built its own lab from the test bed's `check/gen/dicom/lab` recipe.
  - Image: Ubuntu 24.04, DCMTK 3.6.7 (package 3.6.7-9.1build4), pynetdicom 2.1.1, pydicom 2.4.4, scapy 2.5.0, tcpdump 4.99.4. The versions were read inside the image.
  - Network: a private docker bridge of its own (10.214.0.0/24), with this run's own container names. The SCP is at .10 and the SCU at .20.
  - Offloads are off on both ends. tcpdump captures on the SCP's interface.
  - The SCP is a pynetdicom AE `LABPACS` with one server per behaviour (normal, slow C-FIND, called-AE check, Verification only, 2 s network timeout, cancel after the 3rd P-DATA-TF, and a TCP port that never answers). A DCMTK `storescp` serves one injection case.
- **Injections.** These are lab captures too. A scapy script runs in the SCU's network namespace, which stands in for an on-path attacker: its packets carry the SCU's addresses and latest TCP timestamp. It sniffs the live session and sends one 10-byte A-ABORT (`07 00 00000004 00 00 00 00`, Source 0) at the SCU's next sequence number. Only the injected packet is crafted. Everything else on the wire is the real stacks' reaction.
- **First round discarded.** The venv's pynetdicom apps (`storescu`, `findscu`, `echoscu`) shadowed the DCMTK binaries in the PATH. Every `*_dcmtk` case was rerun with `/usr/bin/` binaries, which overwrote those captures. Only the rerun is counted.
- **Crafted edit.** `crafted_inject_idle_nots_pad60` is `lab_inject_idle_nots` with every frame shorter than 60 bytes padded with zero bytes to the Ethernet minimum (scapy). That is what a physical NIC does and a veth does not. 16 of 24 frames are padded.

## Benign (the reported false positive goes here)

| Label | Kind | What it is | Frames / bytes / TCP sessions |
|---|---|---|---|
| lab_release_pnd | lab capture | control: pynetdicom C-ECHO, then A-RELEASE | 16 / 2023 / 1 |
| lab_cancel_scu_pnd | lab capture | pynetdicom SCU calls `abort()` 0.6 s into an 8 MiB C-STORE throttled to 40 Mbit/s. pynetdicom sends the A-ABORT after the dataset, in the same segment as the last P-DATA bytes | 8878 / 9.1 MB / 1 |
| lab_cancel_scp_pnd | lab capture | the SCP aborts a 4 MiB C-STORE it is receiving after the 3rd P-DATA-TF (Source 0); the SCU keeps streaming until the RST | 251 / 309555 / 1 |
| lab_abort_end_dcmtk | lab capture | DCMTK `storescu --abort`: 3 C-STOREs, then A-ABORT instead of A-RELEASE | 46 / 19688 / 1 |
| lab_timeout_dimse_dcmtk | lab capture | DCMTK `findscu --dimse-timeout 1` against a C-FIND SCP that answers after 4 s: the SCU aborts | 16 / 1969 / 1 |
| lab_timeout_dimse_pnd | lab capture | the same with a pynetdicom SCU (`dimse_timeout` 1 s) | 16 / 1999 / 1 |
| lab_timeout_scp_idle_pnd | lab capture | pynetdicom SCU associates and stays idle; the SCP's 2 s network timeout aborts | 12 / 1515 / 1 |
| lab_timeout_acse_dcmtk | lab capture | DCMTK `echoscu --acse-timeout 2` to a port that accepts and never answers: no A-ABORT, the connection is dropped | 7 / 825 / 1 |
| lab_timeout_acse_pnd | lab capture | the same with pynetdicom (`acse_timeout` 2 s): A-ABORT after the A-ASSOCIATE-RQ, no AC ever seen | 9 / 1075 / 1 |
| lab_reject_dcmtk | lab capture | DCMTK `echoscu` to the wrong called AE title: A-ASSOCIATE-RJ, no A-ABORT | 10 / 1081 / 1 |
| lab_reject_pnd | lab capture | the same with pynetdicom | 10 / 1157 / 1 |
| lab_nocontext_dcmtk | lab capture | DCMTK `storescu` (CT image) to a Verification-only SCP: association accepted with no presentation context, connection dropped with no A-ABORT | 26 / 15920 / 1 |
| lab_nocontext_pnd | lab capture | the same with pynetdicom: A-ABORT with Source 2 (service-provider), Reason 0 | 12 / 1523 / 1 |
| stock_dicom_tracker_edges | stock check pcap (crafted) | 4-tuple reuses. Frame 178 is a well-formed A-ABORT ending an association before a TIME_WAIT reuse | 200 / 32890 / 13 |
| stock_dicom_segmenting_benign | stock check pcap (crafted) | segmented C-STOREs, pixel data that reads as PDU headers at segment starts | stock file |

## Silent (other DICOM rules' traffic)

`stock_dicom_dcmtk_benign_attacks` and `stock_dicom_pynetdicom_benign_attacks` (fork lab sessions plus crafted attacks of rules 200-228). Also `stock_dicom_segmenting_attacks`, `stock_dicom_parallel_associations`, `stock_dicom_parallel_sources`, `stock_dicom_rate_windows` and `stock_220.dicom_association_flood`, all crafted. None holds an A-ABORT that starts a segment.

## Attack (A-ABORT injection that took effect)

| Label | Kind | What it is | Frames / bytes / TCP sessions |
|---|---|---|---|
| lab_inject_idle | lab capture, injected packet crafted | pynetdicom SCU: C-ECHO, idle 3 s. 1 s after the C-ECHO-RSP the A-ABORT is injected. The SCP (pynetdicom) closes; the SCU's stack answers with dup ACKs at the injected sequence number, then its own next C-ECHO-RQ there | 25 / 2819 / 1 |
| lab_inject_idle_nots | same, TCP timestamps off on the SCU | 54-byte pure ACKs | 24 / 2469 / 1 |
| crafted_inject_idle_nots_pad60 | crafted edit of the previous one | short frames padded to 60 bytes | 24 / 2565 / 1 |
| lab_inject_idle_dcmscp | lab capture, injected packet crafted | as lab_inject_idle with a DCMTK 3.6.7 `storescp` as the victim | 26 / 2899 / 1 |
| lab_inject_gap_pnd | lab capture, injected packet crafted | pynetdicom SCU, 3 C-STOREs. The A-ABORT is injected at the PDU boundary right after the first dataset, while the SCU waits for the C-STORE-RSP. The SCP closes; the SCU's stack sends 7 dup ACKs at the injected sequence number, and 30 s later its own A-ABORT (DIMSE timeout) at that same number | 68 / 27408 / 2 |

## Evasion (injection that lost the race, dropped by the receiver)

| Label | Kind | What it is |
|---|---|---|
| lab_inject_gap_dcmtk | lab capture, injected packet crafted | DCMTK `storescu`, 3 C-STOREs. The scapy injector was about 16 ms late: the SCU's next command PDU header had already used that sequence number. The SCP took the A-ABORT bytes as duplicate data and the session went on to A-RELEASE (44 frames, 19556 bytes) |
| lab_inject_gap_pnd_nots | lab capture, injected packet crafted | lab_inject_gap_pnd with timestamps off. The injection lost the same race; all 3 C-STOREs succeeded (54 frames, 27268 bytes) |

## Not covered by any trace

- An injector that also resets the spoofed endpoint.
- A victim that resets instead of closing: both tested victims, pynetdicom and DCMTK `storescp`, close with FIN.
- A probe that sees one direction only.
- A reordered pre-abort ACK (the precision risk).
- Injection spoofing the SCP towards the SCU. Only the SCU was spoofed and only an SCP was a victim.
