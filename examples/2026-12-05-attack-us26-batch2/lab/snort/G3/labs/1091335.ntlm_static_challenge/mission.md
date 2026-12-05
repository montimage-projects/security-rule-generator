# Mission: Forced SMB authentication to an impacket smbserver.py capture server (fixed NTLM challenge)
- Scope: lab traces for Snort 3 rule(s) 1091335 (issue #91 batch 2, group G3)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091335
- Protocol: SMB2/3 and SMB1 on TCP 445
- Standards: T1187 Forced Authentication (attack.mitre.org, fetched 2026-12-05); fortra/impacket impacket/smbserver.py (SimpleSMBServer sets challenge "A"*16 -> 0xAA x 8; default b"A"*8; SMB1 non-extended 1122334455667788) and examples/smbserver.py, fetched 2026-12-05; lgandx/Responder Responder.conf (Challenge = Random since at least v2.3.3.9)
- Method: the victim side is a real Samba smbclient authenticating (lab placeholder credentials) to a real impacket smbserver.py, the server attackers run to capture NTLMSSP exchanges
- Traces: attack-smb2.pcap (mode attack-smb2) — impacket fixed server challenge; SMB2 session setup
- Traces: attack-smb1.pcap (mode attack-smb1) — impacket fixed server challenge; SMB1 session setup
- Generator: lab — real client and server
- Server/client: victim python:3.12-slim + impacket 0.12.0 smbserver.py -smb2support; generator alpine:3.22 samba-client
- Destination: labs/1091335.ntlm_static_challenge in ~/experiments/attack-us26-b2/rulegen/snort-G3/repo; copied to examples/2026-12-05-attack-us26-batch2/lab/snort/G3/
- Out of scope: Windows-native clients (dsquery, PsExec, Explorer), encrypted variants

## Log
- 2026-12-05: snort-G3 issue #91 batch 2 → attack-smb2.pcap, attack-smb1.pcap
