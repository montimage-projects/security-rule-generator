# Mission: T1204.001 malicious link fetched with GNU wget (Windows PE and ELF placeholders) and benign downloads
- Scope: lab traces for Snort 3 rule(s) 1091325, 1091326 (issue #91 batch 2, group G3)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091325, 1091326
- Protocol: HTTP on TCP 80
- Standards: T1204.001 User Execution: Malicious Link and T1204 (attack.mitre.org, fetched 2026-12-05); GNU wget src/http.c (User-Agent "Wget/<version>", mirror/wget on GitHub, fetched 2026-12-05); ET Open 2019747/2030244 (Wget User-Agent fetching payloads)
- Method: real GNU wget (alpine package) follows links to an inert 512-byte "MZ" placeholder named like an invoice and an inert ELF placeholder; benign: wget fetching html/tar.gz/pdf, curl and a browser User-Agent fetching the same .exe
- Traces: attack.pcap (mode attack) — GNU wget requests; a Windows executable link; files served
- Traces: benign.pcap (mode benign) — HTTP downloads; wget fetching non-executables; curl fetching the .exe
- Generator: lab — real client and server, real framing
- Server/client: victim nginx:1.27-alpine (www/ holds the placeholders); generator alpine:3.22 with GNU wget, curl, python3
- Destination: labs/1091325.wget_malicious_link in ~/experiments/attack-us26-b2/rulegen/snort-G3/repo; copied to examples/2026-12-05-attack-us26-batch2/lab/snort/G3/
- Out of scope: Windows-native clients (dsquery, PsExec, Explorer), encrypted variants

## Log
- 2026-12-05: snort-G3 issue #91 batch 2 → attack.pcap, benign.pcap
