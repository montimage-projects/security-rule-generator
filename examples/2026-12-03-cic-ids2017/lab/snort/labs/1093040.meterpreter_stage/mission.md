# Mission: Capture the Metasploit Meterpreter stage transfer (windows x86 and x64, python, osx x64 reverse_tcp) from a real multi/handler to a non-executing stager emulator, and a benign trace of length-prefixed file transfers
- Scope: the session stage of a Metasploit reverse_tcp Meterpreter over cleartext TCP (handler ports 4444-4447), for Snort 3 rules sids 1093040-1093043 (issue #90, CIC-IDS2017 "Infiltration": Windows Vista victim compromised with Metasploit, Meterpreter reverse shell; Mac victim infected by a malicious file)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1093040, 1093041, 1093042, 1093043
- Protocol: TCP (Meterpreter staging, no application protocol)
- Standards: T1105 Ingress Tool Transfer (attack.mitre.org/techniques/T1105/, fetched 2026-12-03; the stage is pulled onto the victim); T1571 Non-Standard Port (fetched 2026-12-03; handler port 4444); T1204.002 User Execution: Malicious File (fetched 2026-12-03; how the stager started, not on the wire); CAPEC: none found (fetch_intel.py T1204.002 --capec and T1105 gave no pattern for stage delivery); no CVE (no vulnerability: the victim runs the file)
- Tool modes: windows/meterpreter/reverse_tcp - traced (attack.pcap); windows/x64/meterpreter/reverse_tcp - traced (attack-x64.pcap); python/meterpreter/reverse_tcp - traced (attack-python.pcap); osx/x64/meterpreter/reverse_tcp - traced (attack-osx.pcap); reverse_https / reverse_http - not traced (TLS or HTTP transport, other rules); stageless meterpreter_reverse_tcp - not traced; live Meterpreter session (TLV traffic) - not traced (cyberlab safety rule 2: no working reverse shell)
- Method: Metasploit Framework 6.5.13 sources (lib/msf/core/payload/stager.rb, windows/meterpreter_loader.rb, python/reverse_tcp.rb) -> the real exploit/multi/handler serves each payload; a stager emulator connects as the stager would and reads the stage, never executing it (departure: no code runs on a victim and no session follows)
- Traces: attack.pcap - one connection to 4444: the handler sends a 4-byte little-endian length in its own segment, then the 207 kB x86 metsrv stage whose DOS header is patched with the MZ bootstrap; the stager sends nothing
- Traces: attack-x64.pcap - one connection to 4447: a 4-byte length in its own segment, then the x64 metsrv stage whose DOS header carries the x64 MZ bootstrap (pop r10)
- Traces: attack-python.pcap - one connection to 4445: a 4-byte big-endian length and the base64 of the zlib-compressed (best compression, "eNr") Python Meterpreter
- Traces: attack-osx.pcap - one connection to 4446: the osx x64 intermediate stage and the Mach-O Meterpreter
- Traces: benign.pcap - 3 connections to a file service on 4444 answering with a length-prefixed benign PE, 3 to 4445 answering with base64(zlib(benign Python)), one HTTP download of a benign PE
- Generator: lab - the stage bytes must come from the real handler; the emulator reproduces the stager's socket behaviour exactly (connect, read)
- Server/client: victim (handler) built from metasploitframework/metasploit-framework sha256:c8fdedcdbfa6 (Metasploit 6.5.13, 2026-11-26) + two benign PEs from python:3.12-slim pip; generator python:3.12-slim sha256:5e2bdb1b0d54
- Destination: labs/1093040.meterpreter_stage in the scratch rules repo; traces stay on lg-remote (they carry a Meterpreter binary), hashes in the report
- Out of scope: the delivery of the malicious file (Dropbox over HTTPS, a USB disk), exploitation of a vulnerability, post-exploitation

## Log
- 2026-12-03: snort-rule-generator issue #90 Infiltration (Metasploit stage) -> attack.pcap, attack-python.pcap, attack-osx.pcap, benign.pcap
- 2026-12-03: one handler rc per mode (the combined rc never opened 4446); added attack-x64.pcap (windows/x64/meterpreter/reverse_tcp)
