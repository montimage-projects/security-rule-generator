# Mission: lab captures of volumetric/raw-packet DoS flood wire behaviour for Suricata detection rules
- Scope: hping3-driven TCP SYN / SYN-ACK / RST floods, UDP floods (port 80 and chargen/19), ICMP echo (Smurf payload) and the LAND attack (src==dst) against one internal nginx victim on a TEST-NET /27; for Impact DoS detection rules (T1498.001, T1498.002, T1499.001, T1499.002).
- Consumer: montimage-projects/security-rule-generator Suricata rules; test_rule.sh --attack/--benign + suricata.sh probe.
- Protocol: raw TCP/UDP/ICMP over IPv4; HTTP/1.1 cleartext for the benign client.
- Standards: ATT&CK T1498.001 Direct Network Flood; T1498.002 Reflection Amplification (Fraggle/Smurf payloads); T1499.001 OS Exhaustion Flood (SYN, LAND); T1499.002 Service Exhaustion Flood (SYN-ACK, RST) (all chosen by description); CWE-400; CAPEC-125 Flooding.
- Method: hping3 (antirez, debian bullseye pkg 3.a2.ds2) flood modes at ~333 pps for ~1 s bursts; LAND via hping3 -a victim -s 80 -k -p 80 -S victim; capture-safe rates so tcpdump drops nothing. No real botnet, no external egress; target is the lab victim only.
- Tool modes: hping3 = syn/synack/rst/udpflood/fraggle/smurf/land traced; Metasploit auxiliary/dos/tcp/synflood (spoofed SYN) emulated as mode msfsyn with hping3 --rand-source (source-faithful emulator, not the real MSF module) - marked emulator.
- Traces: syn.pcap, msfsyn.pcap, synack.pcap, rst.pcap, udpflood.pcap, fraggle.pcap, smurf.pcap, land.pcap - each a single-mode flood; benign.pcap - ordinary HTTP GETs + a few pings.
- Generator: lab - real hping3 timing and framing against a real nginx victim; a crafted trace cannot carry flood rate.
- Server/client: nginx:1.27-alpine victim (pinned @sha256); g1suri-dosgen generator image (debian:bookworm-slim, hping3/nmap/slowhttptest/yersinia pinned, SHA256SUMS in image).
- Stand-ins: 198.51.100.2 victim, 198.51.100.3 generator; msfsyn/land spoofed sources stay inside the /27 or are the victim itself.
- Destination: skills repo labs/ (referenced by sids 1092101, 1092107, 1092108, 1092109, 1092110, 1092111, 1092105, 1092106).
- Out of scope: real Metasploit, any non-lab target, external egress, rates high enough to drop capture packets, tuning on evaluation captures.

## Log
- 2026-12-05: raw-flood modes for suricata-G1 (issue #91 batch 2)
