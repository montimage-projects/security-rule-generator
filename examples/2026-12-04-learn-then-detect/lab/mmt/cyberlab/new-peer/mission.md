# Mission: baseline learning window followed by a first contact from a new peer

- Scope: one victim web server, one generator and two clients on an internal TEST-NET Docker network; the generator and client-a learn a cleartext HTTP baseline, and client-b first connects only after the learning window.
- Consumer: `montimage-projects/security-rule-generator` rule 297 (`examples/2026-12-04-learn-then-detect/mmt-rules/297.new_peer.xml`), a baseline-learning rule that flags a TCP SYN between two hosts that never connected during the learning window.
- Protocol: cleartext HTTP/1.1 over TCP port 80.
- Standards: none — behavior-shape evidence for baseline-learning rules, not a specific attack.
- Method: a copy of the `multi-client-baseline` template with two modes: real nginx and real Python clients generate the traffic; in `new-peer` client-b stays silent for the startup plus the 8-second learning window and then connects, in `new-peer-benign` it keeps the baseline from the start.
- Traces: `new-peer.pcap` — an 8-second learning window with port-80 HTTP from the generator and client-a only, followed by client-b's first connections while the baseline continues.
- Traces: `new-peer-benign.pcap` — the same hosts and pacing, with client-b in the baseline from the start, so no host pair is new after the window.
- Generator choice: a real lab is required because the rule learns its baseline over time from real client/server traffic.
- Out of scope: exploit payloads, Internet targets, the new-port and rate-spike modes of the template (covered by `multi-client-baseline`), writing detection rules, running a detector.

`expect.json` must prove client-b is absent from the learning window and present after it in `new-peer.pcap`, and present in the learning window of `new-peer-benign.pcap`.
