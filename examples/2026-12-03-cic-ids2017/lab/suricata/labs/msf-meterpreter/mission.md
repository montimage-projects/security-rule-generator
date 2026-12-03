# Mission: Traces of a Metasploit multi/handler staging a Windows Meterpreter reverse_tcp payload (x86 and x64) to a compromised host, and of a benign length-prefixed PE download, for Suricata rules 1094030-1094031 (Infiltration session stage)
- Scope: the Metasploit Meterpreter reverse_tcp staging transfer over cleartext TCP, for Suricata rules; one handler, one connecting host
- Consumer: suricata-rule-generator (unattended, issue #90 CIC-IDS2017 benchmark): test_rule.sh --attack/--benign for rules 1094030, 1094031
- Protocol: TCP port 4444 (cleartext staged payload; no application dissector)
- Standards: T1204.002 User Execution: Malicious File (https://attack.mitre.org/techniques/T1204/002/, fetched 2026-12-03); T1095 Non-Application Layer Protocol (https://attack.mitre.org/techniques/T1095/, fetched 2026-12-03); CVE: none — the session stage exploits no single CVE
- Method: run the real Metasploit Framework 6.5.13 exploit/multi/handler with payload windows/meterpreter/reverse_tcp (attack) and windows/x64/meterpreter/reverse_tcp (attack-x64); a receive-only emulator opens the reverse connection and reads the 4-byte length prefix and the staged reflective DLL the handler sends ("Sending stage"), executing nothing (cyberlab safety rule 2)
- Tool modes: metasploit multi/handler = windows/meterpreter/reverse_tcp (x86 staged) — attack; windows/x64/meterpreter/reverse_tcp — attack-x64; bind_tcp / HTTPS stagers — not traced: reverse_tcp is the staged cleartext case the dataset describes
- Traces: attack.pcap — the x86 stage: a 4-byte little-endian length (~207 KB) then the reflective-loader bootstrap 4d 5a e8 00 00 00 00 5b 52 45 55 89 e5 …; rule 1094030 fires
- Traces: attack-x64.pcap — the x64 stage: the bootstrap 4d 5a 41 52 55 48 89 e5 48 83 ec 20 e8 00 00 00 00 5b …; rule 1094031 fires
- Traces: benign.pcap — a length-prefixed ordinary Windows PE download (MZ 90 00 03 … DOS header), a look-alike binary transfer on the same port; rules 1094030-1094031 stay silent
- Generator: lab — the staged bytes must be the real handler's, with real TCP framing; a crafted trace could not prove the signature matches current Metasploit
- Server/client: victim metasploitframework/metasploit-framework@sha256:c8fded… (Metasploit 6.5.13, the attacker's handler); generator python:3.12-slim stdlib emulator (the compromised host)
- Stand-ins: none (addresses are Docker's; the rule keys on payload bytes, not addresses)
- Destination: ~/experiments/cic-ids2017-rulegen/suricata/repo/labs/msf-meterpreter (named by the requester)
- Out of scope: the meterpreter TLV session after staging (the emulator never runs the stage), HTTPS/bind stagers, the client-side exploit or malicious-file delivery

## Log
- 2026-12-03: suricata-rule-generator request for issue #90 → attack.pcap, attack-x64.pcap, benign.pcap
