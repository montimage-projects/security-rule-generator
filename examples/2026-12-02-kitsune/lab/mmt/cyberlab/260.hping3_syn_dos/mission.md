# Mission: a real hping3 SYN flood against one web server, and plain HTTP traffic to the same server, for MMT rule 260
- Scope: hping3 TCP SYN flood against an nginx victim, for an mmt-security rule
- Consumer: mmt-rule-generator (Kitsune issue #89): test_rule.sh --attack/--benign for rule 260, probe_attrs.sh on tcp.flags tcp.data_offset
- Protocol: TCP 80
- Traces: attack.pcap — about 3000 SYNs with a 20-byte TCP header (no options) at 1000/s to port 80; rule 260: 40 option-less SYNs to one destination in one second; fires
- Traces: benign.pcap — 5 HTTP GETs over normal handshakes; rule 260 stays silent
- Generator: lab — the rule depends on a rate and on hping3's real header layout
- Server/client: nginx:1.27-alpine victim; debian:bookworm-slim + apt hping3, curl generator
- Destination: ~/experiments/kitsune/lab-mmt/cyberlab/260.hping3_syn_dos (named by the requester); pcaps copied to lab/mmt/ of the example bundle
- Out of scope: --flood at full speed (rate capped at 1000 pps so the capture drops nothing)

## Log
- 2026-12-02: Kitsune SYN DoS rule 260 needs hping3 traces → attack.pcap, benign.pcap

