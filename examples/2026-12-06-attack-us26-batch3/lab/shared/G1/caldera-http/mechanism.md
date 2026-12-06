# caldera-http (attack-us26-b3 G1) — mechanism

## Who is who
- **victim** 203.0.113.102 (c2) — a Caldera-stub HTTP C2 server (Python stdlib) on TCP 8888, reproducing Caldera's /beacon contract. NOT the real Caldera framework.
- **generator** 203.0.113.112 — a Sandcat-stub agent (Python stdlib) reproducing the Caldera HTTP contact; it beacons, is tasked a domain-account-discovery command, and returns an inert canned result.
- **capture** — tcpdump in the tools image on the victim netns, filtering host 203.0.113.112.

Isolated, egress-free bridge; inert canned output only (no real net.exe, no host enumeration).

```mermaid
sequenceDiagram
  participant A as Sandcat agent 203.0.113.112
  participant C2 as Caldera-stub C2 203.0.113.102:8888
  A->>C2: POST /beacon  base64(JSON profile), UA Chrome/60.0.3112.113
  C2-->>A: base64(JSON) instruction: base64('net user /domain')
  A->>C2: POST /beacon  base64(JSON) results (inert account list)
```

## caldera-beacon.pcap
T1087.002 over HTTP: the agent POSTs base64(JSON) profiles to /beacon with Caldera's default Sandcat User-Agent (Mozilla/5.0 ... Chrome/60.0.3112.113 Safari/537.36), is tasked net user /domain (base64 inside the base64(JSON) tasking), and returns an inert canned domain-account listing. Markers: POST /beacon, the default UA, the base64(JSON) body.

## http-browse.pcap
Benign HTTP browsing of the same server: normal GET / and /index.html with a Firefox UA. No /beacon, no Caldera UA, no base64 profile.

## References
- T1087.002 Account Discovery: Domain Account — https://attack.mitre.org/techniques/T1087/002/
- MITRE Caldera Sandcat (gocat) HTTP contact — https://github.com/mitre/sandcat/blob/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/contact/api.go
- MITRE Caldera Sandcat defaults (User-Agent, group) — https://github.com/mitre/sandcat/blob/master/gocat/sandcat.go
