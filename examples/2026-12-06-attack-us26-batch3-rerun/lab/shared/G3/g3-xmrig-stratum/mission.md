# Mission: g3-xmrig-stratum

Goal: a cryptomining Stratum trace (XMRig login/submit) and a same-protocol generic JSON-RPC benign
trace, for T1496 Resource Hijacking detection testing.
Scope: line-delimited JSON-RPC over TCP 3333 on an internal, no-egress bridge. Reimplements XMRig's
Stratum wire messages from xmrig/xmrig src/base/net/stratum/Client.cpp @05dd6dcc406799ba21914c2384f51cb2d59b45ce; mines nothing (inert
nonces/results). Issue #91 batch 3, G3.

Standards:
- T1496 Resource Hijacking (MITRE ATT&CK) — XMRIG cryptocurrency miner
Method: reproduce the documented Stratum messages: login (params login/pass/agent/rigid, agent
"XMRig/<ver>"), submit (job_id, nonce 8-hex, result 64-hex), keepalived. Benign: generic JSON-RPC
(ping/status/get_info/version) on the same port.

Tool modes / Traces:
- attack.pcap — XMRig Stratum login + 2 submits + keepalived; agent "XMRig/6.21.0 ...".
- benign.pcap — generic JSON-RPC calls; no mining markers.

Generator: lab (python:3.12-slim stdlib).
Server/client: python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016; capture cyberlab/tools:local.

## Log
- 2026-12-06: created for issue #91 batch 3 G3.
