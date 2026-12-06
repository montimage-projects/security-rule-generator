# Mission: g3-http-c2

Goal: produce real-protocol HTTP traces carrying the documented wire markers of five HTTP-based
ATT&CK techniques (and a shared same-protocol benign baseline), for detection-rule testing.
Scope: cleartext HTTP (TCP 80) to a static nginx victim on an internal, no-egress bridge; one
generator replays request markers from payloads/<mode>.jsonl. Reimplementation lab (no attack-tool
binaries); bodies/scriptlets are INERT. Issue #91 batch 3, group G3.

Standards:
- T1041 Exfiltration Over C2 Channel (MITRE ATT&CK)
- T1665 Hide Infrastructure (MITRE ATT&CK)
- T1104 Multi-Stage Channels (MITRE ATT&CK)
- T1218.010 System Binary Proxy Execution: Regsvr32 (MITRE ATT&CK)
- T1585.001 Establish Accounts: Social Media (MITRE ATT&CK)
Method: reproduce each tool's documented default HTTP wire behaviour from its public source
(cited per mode in payloads/<mode>.jsonl and in the shared README); markers only, no payloads.

Tool modes / Traces:
- caldera.pcap  — T1041, Caldera Sandcat gocat HTTP contact: POST /beacon (base64 profile) + POST /file/download (file/platform/paw headers) + beacon exfil.
- msf-http.pcap — T1665, Metasploit reverse_http stager GET /aaa9 (checksum8==92) via a proxy hop (Via/X-Forwarded-For).
- covenant.pcap — T1104, Covenant GruntHTTP DefaultHttpProfile: GET /en-us/*.html, Cookie ASPSESSIONID, POST body i=a19ea2...
- regsvr32.pcap — T1218.010, regsvr32 remote COM scriptlet: GET /backdoor.sct, INERT <scriptlet> response.
- social.pcap   — T1585.001, account-registration POSTs to github.com/facebook/live.com (Host header).
- benign.pcap   — normal browsing (GET /, index, css, search, api, login POST); same-protocol benign baseline.

Generator: lab (python:3.12-slim stdlib HTTP client).
Server/client: victim nginx:1.27-alpine@sha256:65645c7b...; generator python:3.12-slim@sha256:5b5fe805...; capture cyberlab/tools:local.

## Log
- 2026-12-06: created for issue #91 batch 3 G3 (lab builder G3).
