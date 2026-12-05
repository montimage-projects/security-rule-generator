# Mission: HTTP login brute force with THC-Hydra's request shapes against a web login page, and normal use of the same page
- Scope: HTTP form and Basic-auth password guessing with THC-Hydra wire behaviour, for Suricata rules 1092301 and 1092302
- Consumer: suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh --attack/--benign for rules 1092301, 1092302
- Protocol: HTTP/1.1 over TCP 80
- Standards: T1586.001 Compromise Accounts: Social Media Accounts (attack.mitre.org, dataset label); T1110.001 Brute Force: Password Guessing (attack.mitre.org)
- Method: thc-hydra hydra-http-form.c (User-Agent "Mozilla/5.0 (Hydra)", form POST) and hydra-http.c (User-Agent "Mozilla/4.0 (Hydra)", Basic auth) → a stdlib client replays those request shapes (emulator, not the hydra binary)
- Tool modes: hydra = http-post-form — hydra-http-form.c; http-get (Basic) — hydra-http.c; http-proxy — not traced: no proxy in the dataset metadata
- Traces: attack.pcap — http-post-form + http-get: 25 form posts and 5 Basic-auth guesses with Hydra User-Agents; rule 1092301 fires; rule 1092302 (>= 10 password posts in 60 s) fires
- Traces: benign.pcap: a browser login (typo then success), browsing, a password change and one Basic-auth request; rules 1092301 and 1092302 stay silent
- Generator: lab — the rate rule needs real server replies and timing
- Server/client: nginx:1.27-alpine answering 200 to every request; python:3.12-slim stdlib client (client.py)
- Destination: labs/t1586-hydra (default: invocation directory)
- Out of scope: the hydra binary itself; HTTPS logins

## Log
- 2026-12-05: suricata-G3 request → attack.pcap, benign.pcap
