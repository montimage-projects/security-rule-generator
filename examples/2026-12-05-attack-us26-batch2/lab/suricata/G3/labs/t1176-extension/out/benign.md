# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:59:01Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Elasticsearch health, indexing (index "history" included), bulk, Kibana searches on 9200; rules stay silent.

| | |
|---|---|
| Mission | Chrome extension (nigamaviral/Malicious-Browser-Extension) uploading browsing history and search URLs to its Elasticsearch backend, and normal Elasticsearch use on the same port |
| Standards | [T1176](https://attack.mitre.org/techniques/T1176/) |
| Lab | `t1176-extension` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:54:37Z |
| Frames | 80 (ether, pcap) |
| Duration | 1.206262 second (first packet 2026-12-05 20:54:30.996343 UTC) |
| Size | 9328 bytes |
| SHA-256 | `f7b9ec672ba1131155b858c62624338101885fd7dc6a2721add839f1a9436a0e` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.27.0.2`** (lab service `generator`, `python:3.12-slim`) talks to **Server `172.27.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.27.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Server<br/>172.27.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "47 frames" --> n1
  n1 -- "33 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `36:cb:f9:32:d3:e8` | `generator` (`python:3.12-slim`) | 47 | 33 | Docker, while the lab ran |
| Server | `172.27.0.1` | `e2:c6:87:59:9e:49` | `victim` (`nginx:1.27-alpine`) | 33 | 47 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1176](https://attack.mitre.org/techniques/T1176/) | Software Extensions (attack.mitre.org |
| Other | — | the dataset's "Browser Extensions") |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** extension/background.js of github.com/nigamaviral/Malicious-Browser-Extension (createRecord, getHistory, timerEvent, onSendHeaders cookie listener, credential port listener, injectionEvent) → a stdlib client replays those XHR requests (same paths, JSON bodies, headers) against nginx standing in for Elasticsearch

## What it contains

- **Protocol:** HTTP/1.1 over TCP 9200 (the extension's baseURL port)
- **Made for:** suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh for rules 1092310-1092312
- **Mission scope:** HTTP exfiltration requests of the Malicious-Browser-Extension background script to an Elasticsearch REST API, for Suricata rules 1092310, 1092311, 1092312
- **Requested:** 2026-12-05: suricata-G3 request → attack.pcap, benign.pcap

### Exchange

26 of 80 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 58284 → 9200 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /_cluster/health HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP/JSON HTTP/1.1 200 OK , JSON (application/json)
  p0->>p1: [11] 0.201 s TCP 58296 → 9200 [SYN]
  p0->>p1: [14] 0.201 s TCP POST /history/_doc HTTP/1.1
  p0->>p1: [16] 0.201 s HTTP/JSON POST /history/_doc HTTP/1.1 , JSON (applicatio…
  p1-->>p0: [18] 0.201 s HTTP/JSON HTTP/1.1 200 OK , JSON (application/json)
  p0->>p1: [23] 0.402 s TCP 58298 → 9200 [SYN]
  p0->>p1: [26] 0.402 s TCP POST /logs-2026.12.05/_doc HTTP/1.1
  p0->>p1: [28] 0.402 s HTTP/JSON POST /logs-2026.12.05/_doc HTTP/1.1 , JSON (ap…
  p1-->>p0: [30] 0.402 s HTTP/JSON HTTP/1.1 200 OK , JSON (application/json)
  p0->>p1: [35] 0.603 s TCP 58314 → 9200 [SYN]
  p0->>p1: [38] 0.603 s TCP POST /_bulk HTTP/1.1
  p0->>p1: [40] 0.603 s HTTP/JSON POST /_bulk HTTP/1.1 , JSON (application/x-ndj…
  p1-->>p0: [42] 0.603 s HTTP/JSON HTTP/1.1 200 OK , JSON (application/json)
  p0->>p1: [47] 0.804 s TCP 58326 → 9200 [SYN]
  p0->>p1: [50] 0.804 s HTTP GET /user/_search?size=20 HTTP/1.1
  p1-->>p0: [52] 0.804 s HTTP/JSON HTTP/1.1 200 OK , JSON (application/json)
  p0->>p1: [57] 1.005 s TCP 33728 → 9200 [SYN]
  p0->>p1: [60] 1.005 s TCP POST /history/data/_search HTTP/1.1
  p0->>p1: [62] 1.005 s HTTP/JSON POST /history/data/_search HTTP/1.1 , JSON (ap…
  p1-->>p0: [64] 1.005 s HTTP/JSON HTTP/1.1 200 OK , JSON (application/json)
  p0->>p1: [69] 1.206 s TCP 33734 → 9200 [SYN]
  p0->>p1: [72] 1.206 s TCP POST /api/telemetry/v2/clusters/_stats HTTP/1.1
  p0->>p1: [74] 1.206 s HTTP/JSON POST /api/telemetry/v2/clusters/_stats HTTP/1.…
  p1-->>p0: [76] 1.206 s HTTP/JSON HTTP/1.1 200 OK , JSON (application/json)
  Note over p0,p1: 54 more frame(s) not drawn, 54 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8", "0.85", "0.9", "0.95", "1", "1.05", "1.1", "1.15", "1.2"]
  y-axis "frames"
  bar [10, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0, 10, 0, 0, 0, 12, 0, 0, 0, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 66
  "HTTP/JSON" : 12
  "HTTP" : 2
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:80 bytes:8024
  ip                                     frames:80 bytes:8024
    tcp                                  frames:80 bytes:8024
      http                               frames:14 bytes:2675
        json                             frames:12 bytes:2287
          tcp.segments                   frames:5 bytes:593
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                33 3466 bytes      47 4558 bytes      80 8024 bytes     0.000000000         1.2063
```

Packets (first 40 of 80) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 58284 → 9200 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200379423 TSecr=0 WS=1024
    2   0.000026   172.27.0.1 → 172.27.0.2   TCP 74 9200 → 58284 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272728435 TSecr=3200379423 WS=1024
    3   0.000044   172.27.0.2 → 172.27.0.1   TCP 66 58284 → 9200 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200379423 TSecr=1272728435
    4   0.000102   172.27.0.2 → 172.27.0.1   HTTP 163 GET /_cluster/health HTTP/1.1 
    5   0.000109   172.27.0.1 → 172.27.0.2   TCP 66 9200 → 58284 [ACK] Seq=1 Ack=98 Win=65536 Len=0 TSval=1272728435 TSecr=3200379423
    6   0.000169   172.27.0.1 → 172.27.0.2   HTTP/JSON 242 HTTP/1.1 200 OK , JSON (application/json)
    7   0.000181   172.27.0.2 → 172.27.0.1   TCP 66 58284 → 9200 [ACK] Seq=98 Ack=177 Win=64512 Len=0 TSval=3200379423 TSecr=1272728435
    8   0.000402   172.27.0.2 → 172.27.0.1   TCP 66 58284 → 9200 [FIN, ACK] Seq=98 Ack=177 Win=64512 Len=0 TSval=3200379424 TSecr=1272728435
    9   0.000421   172.27.0.1 → 172.27.0.2   TCP 66 9200 → 58284 [FIN, ACK] Seq=177 Ack=99 Win=65536 Len=0 TSval=1272728436 TSecr=3200379424
   10   0.000434   172.27.0.2 → 172.27.0.1   TCP 66 58284 → 9200 [ACK] Seq=99 Ack=178 Win=64512 Len=0 TSval=3200379424 TSecr=1272728436
   11   0.200944   172.27.0.2 → 172.27.0.1   TCP 74 58296 → 9200 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200379624 TSecr=0 WS=1024
   12   0.200967   172.27.0.1 → 172.27.0.2   TCP 74 9200 → 58296 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272728636 TSecr=3200379624 WS=1024
   13   0.200980   172.27.0.2 → 172.27.0.1   TCP 66 58296 → 9200 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200379624 TSecr=1272728636
   14   0.201011   172.27.0.2 → 172.27.0.1   TCP 213 POST /history/_doc HTTP/1.1  [TCP segment of a reassembled PDU]
   15   0.201015   172.27.0.1 → 172.27.0.2   TCP 66 9200 → 58296 [ACK] Seq=1 Ack=148 Win=65536 Len=0 TSval=1272728636 TSecr=3200379624
   16   0.201025   172.27.0.2 → 172.27.0.1   HTTP/JSON 158 POST /history/_doc HTTP/1.1 , JSON (application/json)
   17   0.201031   172.27.0.1 → 172.27.0.2   TCP 66 9200 → 58296 [ACK] Seq=1 Ack=240 Win=65536 Len=0 TSval=1272728636 TSecr=3200379624
   18   0.201102   172.27.0.1 → 172.27.0.2   HTTP/JSON 242 HTTP/1.1 200 OK , JSON (application/json)
   19   0.201108   172.27.0.2 → 172.27.0.1   TCP 66 58296 → 9200 [ACK] Seq=240 Ack=177 Win=64512 Len=0 TSval=3200379624 TSecr=1272728636
   20   0.201260   172.27.0.2 → 172.27.0.1   TCP 66 58296 → 9200 [FIN, ACK] Seq=240 Ack=177 Win=64512 Len=0 TSval=3200379625 TSecr=1272728636
   21   0.201272   172.27.0.1 → 172.27.0.2   TCP 66 9200 → 58296 [FIN, ACK] Seq=177 Ack=241 Win=65536 Len=0 TSval=1272728637 TSecr=3200379625
   22   0.201281   172.27.0.2 → 172.27.0.1   TCP 66 58296 → 9200 [ACK] Seq=241 Ack=178 Win=64512 Len=0 TSval=3200379625 TSecr=1272728637
   23   0.401758   172.27.0.2 → 172.27.0.1   TCP 74 58298 → 9200 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200379825 TSecr=0 WS=1024
   24   0.401776   172.27.0.1 → 172.27.0.2   TCP 74 9200 → 58298 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272728837 TSecr=3200379825 WS=1024
   25   0.401788   172.27.0.2 → 172.27.0.1   TCP 66 58298 → 9200 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200379825 TSecr=1272728837
   26   0.401812   172.27.0.2 → 172.27.0.1   TCP 205 POST /logs-2026.12.05/_doc HTTP/1.1  [TCP segment of a reassembled PDU]
   27   0.401815   172.27.0.1 → 172.27.0.2   TCP 66 9200 → 58298 [ACK] Seq=1 Ack=140 Win=65536 Len=0 TSval=1272728837 TSecr=3200379825
   28   0.401826   172.27.0.2 → 172.27.0.1   HTTP/JSON 129 POST /logs-2026.12.05/_doc HTTP/1.1 , JSON (application/json)
   29   0.401828   172.27.0.1 → 172.27.0.2   TCP 66 9200 → 58298 [ACK] Seq=1 Ack=203 Win=65536 Len=0 TSval=1272728837 TSecr=3200379825
   30   0.401942   172.27.0.1 → 172.27.0.2   HTTP/JSON 242 HTTP/1.1 200 OK , JSON (application/json)
   31   0.401977   172.27.0.2 → 172.27.0.1   TCP 66 58298 → 9200 [ACK] Seq=203 Ack=177 Win=64512 Len=0 TSval=3200379825 TSecr=1272728837
   32   0.402146   172.27.0.2 → 172.27.0.1   TCP 66 58298 → 9200 [FIN, ACK] Seq=203 Ack=177 Win=64512 Len=0 TSval=3200379825 TSecr=1272728837
   33   0.402182   172.27.0.1 → 172.27.0.2   TCP 66 9200 → 58298 [FIN, ACK] Seq=177 Ack=204 Win=65536 Len=0 TSval=1272728837 TSecr=3200379825
   34   0.402212   172.27.0.2 → 172.27.0.1   TCP 66 58298 → 9200 [ACK] Seq=204 Ack=178 Win=64512 Len=0 TSval=3200379826 TSecr=1272728837
   35   0.602741   172.27.0.2 → 172.27.0.1   TCP 74 58314 → 9200 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200380026 TSecr=0 WS=1024
   36   0.602771   172.27.0.1 → 172.27.0.2   TCP 74 9200 → 58314 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272729038 TSecr=3200380026 WS=1024
   37   0.602790   172.27.0.2 → 172.27.0.1   TCP 66 58314 → 9200 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200380026 TSecr=1272729038
   38   0.602831   172.27.0.2 → 172.27.0.1   TCP 194 POST /_bulk HTTP/1.1  [TCP segment of a reassembled PDU]
   39   0.602837   172.27.0.1 → 172.27.0.2   TCP 66 9200 → 58314 [ACK] Seq=1 Ack=129 Win=65536 Len=0 TSval=1272729038 TSecr=3200380026
   40   0.602853   172.27.0.2 → 172.27.0.1   HTTP/JSON 128 POST /_bulk HTTP/1.1 , JSON (application/x-ndjson)
… 40 more
```

</details>

## Mechanism: Malicious-Browser-Extension data upload to Elasticsearch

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

### In this trace

```mermaid
sequenceDiagram
  participant C as generator (Elasticsearch clients)
  participant E as victim
  C->>E: health, index into "history" and "logs", bulk, Kibana searches
```

Normal use of an Elasticsearch on the same port, with a legitimate index named "history": the rules stay silent. Lab capture.

### References

- [nigamaviral/Malicious-Browser-Extension background.js](https://github.com/nigamaviral/Malicious-Browser-Extension/blob/master/extension/background.js) — request paths and JSON bodies
- [T1176](https://attack.mitre.org/techniques/T1176/) — Software Extensions

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.port == 9200 && http.request", "min": 7},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.request.uri == \"/history/data/\" || http.request.uri contains \"/cookies/data/\" || http.request.uri contains \"/credentials/data/\" || http.request.uri contains \"/router/data/_search\"", "max": 0, "claim": "none of the extension endpoints"},
  {"filter": "http.request.uri contains \"/history/\"", "min": 2, "claim": "look-alike: a legitimate history index"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 80 frames (1..10000)
- PASS 'tcp.port == 9200 && http.request' matches 7 frame(s), expected 7..∞
- PASS 'http' matches 14 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.request.uri == "/history/data/" || http.request.uri contains "/cookies/data/" || http.request.uri contains "/credentials/data/" || http.request.uri contains "/router/data/_search"' matches 0 frame(s), expected 0..0 [claim: none of the extension endpoints]
- PASS 'http.request.uri contains "/history/"' matches 2 frame(s), expected 2..∞ [claim: look-alike: a legitimate history index]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real server replies; request bytes from the extension's source
- **Server/client:** nginx:1.27-alpine (JSON 200 to everything) as the Elasticsearch stand-in; python:3.12-slim stdlib client
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 9200` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/client.py victim /lab/payloads/benign.jsonl` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `nginx:1.27-alpine` | `sha256:96868d9fa38f` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/arm64/v8 |
| `python:3.12-slim` | `sha256:ff710677e697` | `python@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`client.py`](../client.py) | `c99fd9481b2822fc…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `e60fd78fefbc3442…` | same |
| [`nginx.conf`](../nginx.conf) | `84e0b40332098971…` | same |
| [`payloads/attack.jsonl`](../payloads/attack.jsonl) | `f793bcc8fe6747be…` | same |
| [`payloads/benign.jsonl`](../payloads/benign.jsonl) | `fdb20a7ade174ec5…` | same |

Generator output (last 7 lines of [`benign.generator.log`](benign.generator.log)):

```text
cluster-health: 200
index-doc-history: 200
index-doc-logs: 200
bulk: 200
kibana-search-users: 200
kibana-search-data: 200
browser-telemetry: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1176-extension`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
