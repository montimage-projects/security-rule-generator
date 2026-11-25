# Questions an attended run would have asked (unattended: recommended answer taken)

1. Step 3: the lab's Docker bridge drops every datagram with overlapping fragments (0 frames for attack-id0 and attack-id8738, one attempt each). Use scapy-crafted attack traces, labelled synthetic? -> Recommended and taken: yes; the benign lab capture is kept.
2. Step 4: C2 (explicit fragment test for every ID) also removes the original's alert on a fragment followed by an unfragmented packet reusing its nonzero ID; C3 limits the test to ID 0 and keeps that alert. -> Recommended and taken: C2, change disclosed (candidates.txt, report.md).
3. Step 6: crafted-idreuse-unfrag is passed as --benign (no receiver reassembles a complete datagram with fragments, so there is no overlap), and the stock 25.ip_frag_overlapping_unordered as --silent (rule 23's touching, non-overlapping fragments; 0 alerts for rule 25 since c090083). -> Recommended and taken.
4. Step 7: recall guard and regression diff are both VERDICT COMPLETE, but every attack trace is synthetic and the lab could not capture the attack. Claim COMPLETE or PARTIAL? -> Recommended and taken: PARTIAL (a report may claim less than its verdicts).
5. cyberlab hand-off: keep the lab's built generator image for reruns? -> No person to ask: kept (remove with cyberlab down <lab> --images).
