# Mission: OpenVPN 2.6 TLS client/server handshake (UDP, UDP+tls-crypt, TCP) vs other UDP/TCP traffic on the same port, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2)
- Scope: OpenVPN 2.6 TLS client/server handshake (UDP, UDP+tls-crypt, TCP) vs other UDP/TCP traffic on the same port; traces for suricata-rule-generator test_rule.sh
- Consumer: suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- Protocol: see docker-compose capture filter (udp or tcp)
- Standards: T1133 External Remote Services (attack.mitre.org/techniques/T1133/)
- Method: tool source and documentation fetched in this run → attack-udp.pcap, attack-udp-tlscrypt.pcap, attack-tcp.pcap: openvpn 2.6.19 --tls-client handshake + 12 s of tunnel keepalive against --tls-server (dev null)
- Tool modes: openvpn client = proto udp (default) / tcp-client, with none / tls-auth / tls-crypt control-channel protection — traced: udp, udp+tls-crypt, tcp; tls-auth and tls-crypt-v2 (P_CONTROL_HARD_RESET_CLIENT_V3) — not traced
- Traces: attack-udp.pcap — see mechanism.md
- Traces: attack-udp-tlscrypt.pcap — see mechanism.md
- Traces: attack-tcp.pcap — see mechanism.md
- Traces: benign.pcap — see mechanism.md
- Generator: lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- Server/client: g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- Destination: ~/experiments/attack-us26-b2/rulegen/suricata-G2/labs/g2suri-openvpn (named by the writer)
- Out of scope: dataset traffic; any other technique

## Log
- 2026-12-05: initial traces (attack-udp.pcap, attack-udp-tlscrypt.pcap, attack-tcp.pcap, benign.pcap)
