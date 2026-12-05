# Mission: Chrome extension (nigamaviral/Malicious-Browser-Extension) uploading browsing history and search URLs to its Elasticsearch backend, and normal Elasticsearch use on the same port
- Scope: HTTP exfiltration requests of the Malicious-Browser-Extension background script to an Elasticsearch REST API, for Suricata rules 1092310, 1092311, 1092312
- Consumer: suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh for rules 1092310-1092312
- Protocol: HTTP/1.1 over TCP 9200 (the extension's baseURL port)
- Standards: T1176 Software Extensions (attack.mitre.org; the dataset's "Browser Extensions")
- Method: extension/background.js of github.com/nigamaviral/Malicious-Browser-Extension (createRecord, getHistory, timerEvent, onSendHeaders cookie listener, credential port listener, injectionEvent) → a stdlib client replays those XHR requests (same paths, JSON bodies, headers) against nginx standing in for Elasticsearch
- Tool modes: Malicious-Browser-Extension = history upload, user record and heartbeat, cookie upload, credential upload, reroute and injection polls — background.js; phishing/scriptphish credential messages — not traced separately: same /credentials/data/ request shape
- Traces: attack.pcap — all modes: /user/data, /history/data (search URLs), /cookies/data, /credentials/data, /router|js|dom/data/_search on 9200; rules 1092310, 1092311, 1092312 fire
- Traces: benign.pcap: Elasticsearch health, indexing (index "history" included), bulk, Kibana searches on 9200; rules stay silent
- Generator: lab — real server replies; request bytes from the extension's source
- Server/client: nginx:1.27-alpine (JSON 200 to everything) as the Elasticsearch stand-in; python:3.12-slim stdlib client
- Destination: labs/t1176-extension
- Out of scope: Chrome itself, the extension install (local), Elasticsearch internals

## Log
- 2026-12-05: suricata-G3 request → attack.pcap, benign.pcap
