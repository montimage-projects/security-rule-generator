# Mission: THC Hydra web-login brute force (default and custom User-Agent) and human logins
- Scope: lab traces for Snort 3 rule(s) 1091330, 1091331 (issue #91 batch 2, group G3)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091330, 1091331
- Protocol: HTTP on TCP 80
- Standards: T1586.001 Compromise Accounts: Social Media Accounts and T1586 (metadata technique), T1110.001 Password Guessing (attack.mitre.org, fetched 2026-12-05); vanhauser-thc/thc-hydra hydra-http-form.c ("Mozilla/5.0 (Hydra)") and hydra-http.c ("Mozilla/4.0 (Hydra)"), fetched 2026-12-05; ET Open 2011497
- Method: real THC Hydra (alpine package) against a lab login application: http-post-form with the default User-Agent, http-get Basic, http-post-form with H=User-Agent override; 41 passwords, 4 tasks, stop on success
- Traces: attack.pcap (mode attack) — Hydra default http-form User-Agent; password guesses; more than 10 POSTs in 10 s (rule 1091331 threshold)
- Traces: attack-basic.pcap (mode attack-basic) — Hydra http-get User-Agent; Basic guesses
- Traces: attack-ua.pcap (mode attack-ua) — custom User-Agent replaces the default; more than 10 POSTs in 10 s
- Traces: benign.pcap (mode benign) — human logins; human pace; no Hydra
- Generator: lab — the rate rule needs real timing
- Server/client: victim python:3.12-alpine running app/login_app.py; generator alpine:3.22 with hydra
- Destination: labs/1091330.hydra_http_form in ~/experiments/attack-us26-b2/rulegen/snort-G3/repo; copied to examples/2026-12-05-attack-us26-batch2/lab/snort/G3/
- Out of scope: Windows-native clients (dsquery, PsExec, Explorer), encrypted variants

## Log
- 2026-12-05: snort-G3 issue #91 batch 2 → attack.pcap, attack-basic.pcap, attack-ua.pcap, benign.pcap
