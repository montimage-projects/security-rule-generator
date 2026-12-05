# Mission: OpenSSH session on non-standard port 2200 (attack) vs port 22 (benign), for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2)
- Scope: OpenSSH session on non-standard port 2200 (attack) vs port 22 (benign); traces for suricata-rule-generator test_rule.sh
- Consumer: suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- Protocol: see docker-compose capture filter (tcp)
- Standards: T1571 Non-Standard Port (attack.mitre.org/techniques/T1571/)
- Method: tool source and documentation fetched in this run → ssh client logs in to sshd listening on TCP 2200 (two sessions, key auth, runs id/uname)
- Tool modes: ssh = OpenSSH client/server session on a chosen port (-p) — ssh(1), sshd_config(5)
- Traces: attack.pcap — see mechanism.md
- Traces: benign.pcap — see mechanism.md
- Generator: lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- Server/client: g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- Destination: ~/experiments/attack-us26-b2/rulegen/suricata-G2/labs/g2suri-ssh2200 (named by the writer)
- Out of scope: dataset traffic; any other technique

## Log
- 2026-12-05: initial traces (attack.pcap, benign.pcap)
