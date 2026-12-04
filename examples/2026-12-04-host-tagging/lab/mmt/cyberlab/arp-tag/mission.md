# Mission: an ARP-poisoning MitM whose attacker host keeps sending after the first alert, beside a bystander that must stay untagged

- Scope: one victim UDP receiver, one benign peer, one benign bystander and one attacker/generator on an internal TEST-NET Docker network; a direct baseline is learned before the attacker poisons the victim and peer caches and relays their stream, and the attacker host shows itself again after a quiet gap.
- Consumer: `montimage-projects/security-rule-generator` #96 host-tagging rules (`examples/2026-12-04-host-tagging/mmt-rules/300.mac_tag_frame_binding.xml`): a frame-binding detector stores the deviating MAC, and a tag property alerts on later frames from or to that MAC, ARP included, until the tag expires.
- Protocol: UDP over port 5000, broadcast and unicast ARP, and a harmless ICMP probe.
- Standards: RFC 826 An Ethernet Address Resolution Protocol (RFC 826); CAPEC-94 Adversary in the Middle (AiTM) (CAPEC); ATT&CK T1557.002 Adversary-in-the-Middle: ARP Cache Poisoning (ATT&CK).
- Method: a copy of the `arp-binding-baseline` lab (security-rule-generator #95) with two additions: a bystander that streams UDP to the victim for the whole run with its own fixed MAC, and a quiet tail after which the attacker truthfully announces its own binding and repeats the harmless ICMP probe, in both modes.
- Traces: `attack.pcap` — an 8-second learning window with the direct victim-peer and victim-bystander streams, then repeated forged ARP replies binding the peer IP to the attacker MAC and relayed stream frames while the bystander keeps its direct exchange, then a quiet gap of at least 5 s and the attacker's own ARP announcement and ICMP probe.
- Traces: `benign.pcap` — the same hosts, streams and tail, with no forged binding and no relay.
- Generator choice: a real lab is required because the rules learn timing and per-host bindings from real ARP, UDP and ICMP traffic.
- Out of scope: kernel forwarding, Internet targets, exploit payloads, writing detection rules, running a detector, and modifying the `arp-binding-baseline` template.

`expect.json` must prove the learned baseline (peer and bystander) before 8 seconds, the deviation absent before 8 seconds and repeated after it, the bystander's direct exchange during the relay, never through the attacker, and the attacker's tail frames after a quiet gap.
