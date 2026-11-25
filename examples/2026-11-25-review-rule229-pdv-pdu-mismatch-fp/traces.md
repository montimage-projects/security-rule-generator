# Traces

No capture is in this bundle. Each trace is described here by its guard label. Kinds: stock check capture (rung 2/4 of the ladder, from the test bed's `check/pcap`), lab capture (rung 3), or **CRAFTED**.

**Lab captures.** These come from the test bed's own DICOM lab (`check/gen/dicom/lab`: the pynetdicom 2.1.1 SCP, DCMTK 3.6.7 and pynetdicom clients, Ubuntu 24.04 containers). The lab was copied and run under private container and network names on 10.229.0.0/24, with offloads off (MTU-size segments, 1448-byte payloads), and tcpdump reported 0 packets dropped. It is not cyberlab, which has no DICOM lab. The TCP segmentation comes from real stacks. The images are generated: their pixel data is seeded uniform 16-bit noise (`random.Random(seed).randbytes`), standing in for the noisy pixel data of real large images.

**CRAFTED traces.** These were made with scapy through the helpers of the test bed's `check/gen/dicom/dicom_pcaps.py` (imported, not edited). They use the generator's fixed SCP address 10.77.0.10:11112 and clients 10.229.1.x. "Tampered" means a P-DATA-TF whose first PDV Item Length has been rewritten (fuzz rule 38), so that pdv_length + 4 != PDU length.

| Label | Kind | What it is | Size |
|---|---|---|---|
| `lab-cstore-dcmtk-noise` | benign, lab capture | DCMTK echoscu, then storescu sending 4 CT images of 2048 x 2048 x 16 bit (8 MiB of noise pixel data each) in one association; the 12-byte PDU+PDV header of each P-DATA-TF is in a segment of its own | 2 TCP connections, 37824 packets, 26802 payload segments, 33.6 MB payload |
| `lab-cstore-pynetdicom-noise` | benign, lab capture | the same with a pynetdicom client (one write per PDU, coalesced into MSS segments) | 2 TCP connections, 33997 packets, 25645 payload segments, 33.6 MB payload |
| `cstore-dcmtk-pdata-like-data` | benign, CRAFTED | two DCMTK-segmented C-STOREs of 56000 zero pixel bytes, with bytes that read as a P-DATA-TF header (type 4, PDU length 4096, PDV length 50) at every body-segment start; one header split 4 + 8, one body segment not captured; no PDU is malformed | 1 connection, 136 packets, 112 KB payload |
| `cstore-pynetdicom-pdata-like-data` | benign, CRAFTED | one C-STORE of 60000 pixel bytes in MSS segments (pynetdicom-like), with the same P-DATA-TF-like bytes at every segment start inside the pixel data | 1 connection, 59 packets, 61 KB payload |
| `multi-pdv-pdata` | benign, CRAFTED | two associations, each with one P-DATA-TF that carries two PDV items (PS3.8 9.3.5): a C-STORE-RQ command and its data set, and a C-FIND-RQ command and its identifier | 2 connections, 38 packets |
| `dicom_segmenting_benign` | benign, stock check capture (crafted upstream) | the fork's tracker check: split headers, pixel data that reads as the headers the other tracker rules flag, a lost segment, a 20 MiB P-DATA-TF | 4 connections, 137 packets |
| `dicom_tracker_edges` | benign, stock check capture (crafted upstream) | reuses of a 4-tuple, a capture loss, data that starts like an A-ASSOCIATE-RQ | 7 connections, 200 packets |
| `pdv-tamper-dcmtk` | attack, CRAFTED | one association, three DCMTK-segmented C-STOREs; in each, the second data-set P-DATA-TF is tampered (PDV length 50, 0, 0xFFFFFFF0) | 1 connection, 65 packets, 3 tampered PDUs |
| `pdv-tamper-after-data` | attack, CRAFTED | in one connection: a C-STORE with PDU headers split 3 + 3, 1 + 5, 5 + 1, a DCMTK-segmented C-STORE with a 4 + 8 header split and a body segment not captured, then a C-STORE with one tampered P-DATA-TF (PDV length 50) | 1 connection, 67 packets, 1 tampered PDU |
| `pdv-tamper-scp-direction` | attack, CRAFTED | a C-FIND whose first C-FIND-RSP P-DATA-TF from the SCP is tampered (PDV length 50) | 1 connection, 24 packets, 1 tampered PDU |
| `pdv-tamper-short-assoc-segment` | evasion, CRAFTED | the A-ASSOCIATE-RQ sent as 98 bytes + rest (fork issue #29), then a C-STORE with one tampered P-DATA-TF | 1 connection, 32 packets, 1 tampered PDU |
| `pdv-tamper-after-lost-header` | evasion, CRAFTED | a C-STORE in MSS segments whose segment holding the third PDU header is not captured, then a C-STORE with one tampered P-DATA-TF | 1 connection, 40 packets, 1 tampered PDU |
| `dicom_segmenting_attacks` | silent, stock check capture | attacks of rules 200, 208, 216, 226 after segmented data | 22 connections, 344 packets |
| `dicom_dcmtk_benign_attacks` | silent, stock check capture | DCMTK lab sessions plus crafted attacks of the other DICOM rules | 33 connections, 604 packets |
| `dicom_pynetdicom_benign_attacks` | silent, stock check capture | pynetdicom lab sessions plus the same attacks | 28 connections, 538 packets |
| `dicom_parallel_associations` | silent, stock check capture | 128 associations open at once, each ending with a PDU of type 9 (rule 200) | 384 packets |
| `dicom_parallel_sources` | silent, stock check capture | rules 220 and 223 with 10 sources | 320 packets |
| `dicom_rate_windows` | silent, stock check capture | rate windows of rules 220, 223, 228 | 78 connections, 768 packets |
| `220.dicom_association_flood` | silent, stock check capture | rule 220's association flood | 59 connections, 472 packets |

The stock captures are listed as crafted upstream wherever `check/gen/dicom/README.md` says so. Only the two `*_benign_attacks` captures hold lab-recorded sessions.

Not replayed: the medium and big benign captures behind issue #28's 370 and 4440. They and their stress generator are not committed (fork issue #30).
