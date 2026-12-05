# Mission: a user follows a malicious link with GNU Wget and downloads an executable (inert PE and ELF stand-ins), and normal Wget and browser downloads
- Scope: HTTP downloads by GNU Wget of Windows/Linux executables from a link, for Suricata rule 1092320
- Consumer: suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh for rule 1092320 (helper 1092321)
- Protocol: HTTP/1.1 over TCP 80 and TCP 8080 (the dataset names TCP: a non-standard port is traced)
- Standards: T1204.001 User Execution: Malicious Link (attack.mitre.org)
- Method: T1204.001 (a user clicks or runs a link that downloads a payload) with the dataset's named tool, GNU Wget → real wget fetches inert executables from a real nginx
- Tool modes: wget = plain URL download (default User-Agent Wget/<version>, GNU Wget manual); -U custom User-Agent — traced only in benign as a browser look-alike
- Traces: attack.pcap — wget default: a PE stand-in on 80 and an ELF stand-in on 8080; rule 1092320 fires
- Traces: benign.pcap: wget fetches text, HTML and PDF; the same .exe fetched with a Chrome User-Agent; rule 1092320 stays silent
- Generator: lab — real wget, real server
- Server/client: nginx:1.27-alpine serving www/; GNU Wget from debian:12-slim (generator-image)
- Destination: labs/t1204-wget
- Out of scope: running the download; HTTPS links

## Log
- 2026-12-05: suricata-G3 request → attack.pcap, benign.pcap
