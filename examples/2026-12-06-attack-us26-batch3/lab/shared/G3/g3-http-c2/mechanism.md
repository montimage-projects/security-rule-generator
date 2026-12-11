# Mechanism — g3-http-c2 (HTTP C2 reimplementation markers)

## Who is who
- victim 198.51.100.64/27 bridge, nginx:1.27-alpine — a static web server; answers 200 to every
  request and serves an INERT COM scriptlet for *.sct. It executes nothing.
- generator python:3.12-slim — replays the request markers of payloads/<mode>.jsonl, one TCP
  connection per request, to victim:80.
- capture cyberlab/tools:local — tcpdump sidecar sharing the victim netns, writes out/<mode>.pcap.

All traffic is cleartext HTTP on TCP 80, on an internal bridge with no route off-host.

## How each attack works (reimplementation, markers from public source)
Each mode reproduces the **documented default HTTP wire behaviour** of a real tool, from its public
source. No tool binary runs here; only the observable request bytes (method, URI, headers, body) are
reproduced. See payloads/<mode>.jsonl headers for the exact source file + commit for every marker.

```mermaid
sequenceDiagram
  participant G as generator (agent/stager stand-in)
  participant V as victim nginx (C2 stand-in)
  G->>V: HTTP request carrying the tool's marker (URI/header/cookie/body)
  V-->>G: 200 (or INERT scriptlet for *.sct)
```

- **caldera.pcap (T1041)** — Caldera Sandcat gocat HTTP contact: POST /beacon with a base64 profile
  body, a POST /file/download carrying file/platform/paw headers, and a larger base64 beacon = exfil
  over the C2 channel.
- **msf-http.pcap (T1665)** — Metasploit reverse_http stager first-request GET whose URI checksum8
  equals 92 (URI_CHECKSUM_INITW); Via/X-Forwarded-For headers stand for the proxy the real C2 hides behind.
- **covenant.pcap (T1104)** — Covenant Grunt DefaultHttpProfile: multi-stage GET /en-us/index.html
  (stage 1) then /en-us/docs.html (stage 2) and a grunt POST result; default Cookie and POST body.
- **regsvr32.pcap (T1218.010)** — regsvr32 /i:http://.../backdoor.sct scrobj.dll: GET of a remote .sct;
  the response is an INERT <scriptlet><registration><script> that only sets a marker string.
- **social.pcap (T1585.001)** — account-registration POSTs to github.com/www.facebook.com/signup.live.com
  (Host header); on the wire this is ordinary account creation.
- **benign.pcap** — normal browsing to the same server; none of the attack markers present.

## References
- T1041 https://attack.mitre.org/techniques/T1041/  | Caldera Sandcat gocat/contact/api.go @1a688193ede137bb62d99084823fefd06d7f3e7d
- T1665 https://attack.mitre.org/techniques/T1665/  | Metasploit uri_checksum.rb @e5ae2aa5121bcc419b131c3ed38cdbe8a6de7764
- T1104 https://attack.mitre.org/techniques/T1104/  | Covenant DefaultHttpProfile.yaml @15b1fad37f29affb75c4652566d0123c20d5afd9
- T1218.010 https://attack.mitre.org/techniques/T1218/010/ | LOLBAS Regsvr32
- T1585.001 https://attack.mitre.org/techniques/T1585/001/
