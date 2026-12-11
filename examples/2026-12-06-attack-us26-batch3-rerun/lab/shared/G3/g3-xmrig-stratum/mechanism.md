# Mechanism — g3-xmrig-stratum (cryptomining Stratum vs generic JSON-RPC)

## Who is who
- victim 198.51.100.64/27, python:3.12-slim — a line-delimited JSON-RPC/Stratum stub pool on TCP 3333;
  answers login with a fake job, submit with {"status":"OK"}. Mines nothing, runs no payload.
- generator python:3.12-slim — the XMRig miner reimplementation (attack) or a generic JSON-RPC client (benign).
- capture cyberlab/tools:local — tcpdump sidecar, out/<mode>.pcap, tcp port 3333.

## How the attack works
XMRig connects to a mining pool over Stratum (JSON-RPC over TCP), logs in with the wallet and an
agent string "XMRig/<version>", receives a job, and submits shares. The login/submit/keepalived
messages and the XMRig agent string are the wire markers of T1496 resource hijacking.

```mermaid
sequenceDiagram
  participant M as miner (XMRig reimpl)
  participant P as pool stub
  M->>P: {"method":"login","params":{"agent":"XMRig/6.21.0",...}}
  P-->>M: {"result":{"job":{...}}}
  M->>P: {"method":"submit","params":{"nonce":"...","result":"..."}}
  P-->>M: {"result":{"status":"OK"}}
  M->>P: {"method":"keepalived",...}
```

## Traces
- **attack.pcap (T1496)** — Stratum login (agent XMRig/6.21.0), two share submits, keepalived.
- **benign.pcap** — generic JSON-RPC (ping/status/get_info/version) on the same port; no mining markers.

## References
- T1496 https://attack.mitre.org/techniques/T1496/
- XMRig Stratum https://github.com/xmrig/xmrig/blob/05dd6dcc406799ba21914c2384f51cb2d59b45ce/src/base/net/stratum/Client.cpp
