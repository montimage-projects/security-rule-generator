# Mission: port knocking with knockd to open a hidden SSH port, plus ordinary connections and a filtered-port retry as benign
- Scope: TCP SYN port knocking (knockd) to open sshd, for an mmt-security rule
- Consumer: mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rule 345
- Protocol: TCP (knock ports 7000, 8000, 9000; SSH 22; HTTP 8080)
- Standards: T1205.001 Traffic Signaling: Port Knocking (attack.mitre.org, fetched 2026-12-05)
- Method: jvinet/knock knockd.conf example (openSSH sequence 7000,8000,9000, seq_timeout 5) and knock.c (one non-blocking connect per port) → knock, then ssh
- Tool modes: knock = TCP SYN sequence — knock.c; knock -u UDP sequence — not traced: knockd.conf example uses tcpflags=syn; knockd one_time_sequences — not traced: same wire behaviour per sequence
- Traces: attack.pcap — TCP knock: SYNs to 7000, 8000, 9000 (RST), SYN-ACK from 22, ssh session, close sequence; rule 345: 3 to 10 unanswered SYN ports then a SYN-ACK on another port within 30 s; fires
- Traces: benign.pcap — HTTP to 8080 and one ssh attempt to the filtered 22 with SYN retransmissions; rule 345 stays silent
- Generator: lab — real knockd, knock client, iptables and OpenSSH
- Server/client: knockd 0.8 and knock client, iptables, OpenSSH 9.2, BusyBox httpd (Debian 12 packages) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
- Destination: this directory (writer work dir on the DGX)
- Out of scope: UDP knocks, single-packet authorization (fwknop)

## Log
- 2026-12-05: issue #91 batch 2 → attack.pcap, benign.pcap
