# Mission: File exfiltration in ICMP echo-request data with hping3 (attack) vs ordinary pings (benign), for a Snort 3 rule
- Scope: ICMP data exfiltration (T1048.003) with hping3; kernel echo responder
- Consumer: snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- Protocol: ICMP echo (IPv4)
- Standards: T1048.003 Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol (attack.mitre.org/techniques/T1048/003/, fetched 2026-12-05)
- Method: hping3(8) -1 (ICMP mode) -E <file> -d <size>: the data of each packet is read from the file → 12 echo requests of 500 bytes carrying a credential CSV
- Tool modes: hping3 = -1 -E file -d N (ICMP data from file) — hping3(8); --sign / plain -d padding — not traced: not exfiltration
- Traces: attack.pcap — hping3 -1 -E exfil.csv -d 500 -c 12: CSV bytes in echo data; rule 1091203 fires
- Traces: benign.pcap — iputils ping (56 and 1200 bytes), Windows-style 32-byte alphabet, BSD-style; rule 1091203 stays silent
- Generator: lab — the real tool runs in a lab container (real stack timing and framing)
- Server/client: snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- Destination: this lab directory (named by the caller); traces consumed in place
- Out of scope: ICMP tunnels with their own framing (ptunnel, icmpsh)

## Log
- 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap
