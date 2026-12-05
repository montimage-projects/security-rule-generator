# Mechanism: Malicious-Browser-Extension data upload to Elasticsearch

**Who is who:** the attacker side is the lab's `generator` service, replaying the extension's background-script requests (the infected browser); the collection server is the `victim` service, nginx standing in for the attacker's Elasticsearch on TCP 9200. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant B as generator (infected Chrome extension)
  participant E as victim (Elasticsearch stand-in :9200)
  B->>E: POST /user/data/<userid> {"info":{...}}
  B->>E: POST /history/data/ {"url":["<ms>:   https://www.google.com/search?q=..."],"userid":...}
  loop every 60 s
    B->>E: GET /router/data/_search, POST /user/data/<userid>/_update {"doc":{"last_seen":...}}
  end
  B->>E: POST /cookies/data/<userid><hash>, POST /credentials/data/
  loop every 30 s
    B->>E: GET /js/data/_search?q=data.userid:..., GET /dom/data/_search?q=...
  end
```

The extension (installed unpacked in Chrome) reads chrome.history on every completed navigation and posts the visited URLs, search-engine queries included, to a fixed Elasticsearch REST endpoint with XMLHttpRequest. Each history entry is written as "<lastVisitTime ms>:   <url>" (three spaces) under the index path /history/data/. Cookies and typed passwords go to /cookies/data/ and /credentials/data/, and the extension polls /router/data/_search, /js/data/_search and /dom/data/_search for redirect and injection orders. A detector keys on these fixed index paths combined with the JSON shapes the script builds.

## attack.pcap

```mermaid
sequenceDiagram
  participant B as generator
  participant E as victim
  B->>E: 9 requests (record, 2 history uploads, heartbeat, router poll, cookie, credential, js and dom polls)
```

Rules 1092310 (history upload), 1092311 (cookie/credential upload) and 1092312 (order polls) fire. Lab capture; the request bytes follow background.js, the client is a stdlib emulator.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as generator (Elasticsearch clients)
  participant E as victim
  C->>E: health, index into "history" and "logs", bulk, Kibana searches
```

Normal use of an Elasticsearch on the same port, with a legitimate index named "history": the rules stay silent. Lab capture.

## References
- [nigamaviral/Malicious-Browser-Extension background.js](https://github.com/nigamaviral/Malicious-Browser-Extension/blob/master/extension/background.js) — request paths and JSON bodies
- [T1176](https://attack.mitre.org/techniques/T1176/) — Software Extensions
