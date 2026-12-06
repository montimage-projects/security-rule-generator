# HTTP DoS lab — mechanism

## Who is who
- **victim** 203.0.113.18 — nginx:1.27-alpine on TCP/80.
- **generator** 203.0.113.19 — Debian 12 running slowhttptest, slowloris.pl, GoldenEye, HULK (py3 port).
- **capture** — tcpdump in the victim netns (tcp port 80).

## How the attacks work
```mermaid
sequenceDiagram
  participant A as attacker 203.0.113.19
  participant V as nginx 203.0.113.18
  A->>V: slowhttptest.pcap  many connections, slow headers, Referer: TESTING_PURPOSES_ONLY
  A->>V: slowloris.pcap  partial GET held open, MSIE 7.0 / MSOffice 12 UA, X-a: b
  A->>V: goldeneye.pcap  randomized GET/POST flood (no-cache, random query)
  A->>V: hulk.pcap  randomized GET flood, fixed Accept-Charset, referer list
```

## References
- ATT&CK T1499.002 https://attack.mitre.org/techniques/T1499/002/
- ATT&CK T1499.003 https://attack.mitre.org/techniques/T1499/003/
- slowhttptest https://github.com/shekyan/slowhttptest (referer TESTING_PURPOSES_ONLY)
- slowloris.pl https://github.com/llaera/slowloris.pl (MSIE UA, X-a header)
- GoldenEye https://github.com/jseidl/GoldenEye ; HULK https://github.com/grafov/hulk
