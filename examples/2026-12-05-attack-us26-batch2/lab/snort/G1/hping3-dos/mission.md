# Mission: lab captures of hping3 DoS flood variants (direct UDP, Fraggle, Smurf, spoofed SYN, LAND, SYN-ACK reflection) against a single lab victim
- Scope: hping3-generated network/endpoint DoS floods for ATT&CK T1498.001/T1498.002/T1499.001/T1499.002, plus one benign trace; for the snort-rule-generator skill
- Consumer: snort-rule-generator (test_rule.sh --attack/--benign; snort.sh probe) for issue #91 batch 2 group G1
- Protocol: UDP/53, UDP/19 (chargen), ICMP echo, TCP/80 — all cleartext, all IPv4
- Standards: T1498.001 Network DoS: Direct Network Flood; T1498.002 Network DoS: Reflection Amplification; T1499.001 Endpoint DoS: OS Exhaustion Flood; T1499.002 Endpoint DoS: Service Exhaustion Flood (all ATT&CK Enterprise, confirmed by fetch_intel.py in this run)
- Method: hping3 (antirez/hping master) run with the documented flags for each flood; hping2.h pins the defaults relied on (DEFAULT_SRCWINSIZE 512, data_size 0). Deviations from a real campaign: counts capped (-c) so the run ends; spoofing confined to lab addresses except the spoofed-SYN flood (--rand-source, arbitrary source, no egress). Fraggle/chargen is sent direct from the attacker (not victim-spoofed) so the chargen amplification replies are visible in the capture; Smurf uses a unicast reflector stand-in (victim answers its own spoofed echo requests) since Docker/Linux drops directed broadcast; the DHCP, dnsdrdos, Metasploit and LOIC-UDP traces are source-faithful emulators (labelled synthetic-tool)
- Tool modes: hping3 = --udp flood (udp); --udp -p 19 direct (chargen/Fraggle); --icmp -a victim (Smurf); -S --rand-source (syn); -S -a victim -k (land); -SA (synack); nping --flags RST (rst). Emulators: LOIC UDP "U dun goofed" (loic_udp); DHCPig DISCOVER flood (dhcp); dnsdrdos google.com A reflection (dns); Metasploit synflood (metasploit). Benign: ordinary client (benign), dig A lookups (dns_benign), GET + closed-port burst (benign_burst)
- Traces: udp.pcap (empty UDP flood); loic_udp.pcap (LOIC "U dun goofed"); chargen.pcap (Fraggle, UDP/19); icmp.pcap (Smurf echo); syn.pcap (spoofed SYN, window 512); land.pcap (LAND src==dst); synack.pcap (SYN-ACK reflection); rst.pcap (nping RST flood); dhcp.pcap (DISCOVER starvation); dns.pcap (dnsdrdos google.com A); metasploit.pcap (randomized SYN flood); benign.pcap, dns_benign.pcap, benign_burst.pcap (benign)
- Generator: lab — real hping3 for the packet shapes, timing and flags
- Server/client: victim python:3.12-slim (stdlib responder on TCP/80, UDP/19 chargen, UDP/53); generator Debian 11 with distro hping3
- Stand-ins: 203.0.113.2 = lab victim, 203.0.113.3 = attacker; spoofed sources are lab/TEST-NET or (SYN flood) random
- Destination: this lab directory
- Out of scope: real amplification ratios, directed-broadcast smurf, any non-lab host, egress

## Log
- 2026-12-05: initial G1 hping3 DoS flood captures for issue #91 batch 2
