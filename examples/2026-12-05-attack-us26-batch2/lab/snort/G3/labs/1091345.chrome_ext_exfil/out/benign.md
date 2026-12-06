# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:51:38Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Form POST with a web Origin, a search GET, an extension telemetry POST without page URLs, a JSON POST containing a URL from a web Origin (mode benign).

| | |
|---|---|
| Mission | Malicious Chrome extension posting browsing history to a remote server (crafted) and benign browser/extension HTTP |
| Standards | [T1176.001](https://attack.mitre.org/techniques/T1176/001/), [T1176](https://attack.mitre.org/techniques/T1176/) |
| Lab | `1091345.chrome_ext_exfil` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T20:51:19Z |
| Frames | 40 (ether, pcap) |
| Duration | 0.023498 seconds (first packet 2025-12-05 16:00:00.000500 UTC) |
| Size | 4612 bytes |
| SHA-256 | `e223f15bac5e52cef7368c487b93efe2b45f0630ccf19f311be2ee315f62fa70` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `10.26.3.39`** talks to **Server `10.26.3.50`**. The trace is crafted: the generator wrote these addresses, and no host or network was involved.

```mermaid
flowchart LR
  subgraph net["crafted trace: addresses written by the generator, no network used"]
    n0["Client<br/>10.26.3.39"]
    n1["Server<br/>10.26.3.50"]
  end
  n0 -- "24 frames" --> n1
  n1 -- "16 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `10.26.3.39` | `02:00:00:00:00:01` | — | 24 | 16 | `Roles:` line in mechanism.md |
| Server | `10.26.3.50` | `02:00:00:00:00:02` | — | 16 | 24 | `Roles:` line in mechanism.md |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1176.001](https://attack.mitre.org/techniques/T1176/001/) | Software Extensions: Browser Extensions and |
| ATT&CK technique | [T1176](https://attack.mitre.org/techniques/T1176/) | (attack.mitre.org, fetched 2026-12-05) |
| Other | — | no CVE |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** nigamaviral/Malicious-Browser-Extension extension/background.js (sendPostRequest: XHR POST, Authorization Basic, Content-Type application/json;charset=UTF-8; createRecord -> /user/data/<userid>; getHistory -> /history/data/ with "url":["<ms>:   <url>"]); a cross-origin POST from an extension background page carries Origin: chrome-extension://<id>; credentials replaced by a lab placeholder

## What it contains

- **Protocol:** HTTP/1.1 cleartext, attacker collector on TCP 9200 (Elasticsearch REST, as in the source) and ordinary web on 80
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091345
- **Mission scope:** crafted (synthetic) traces for Snort 3 rule(s) 1091345 (issue #91 batch 2, group G3, T1176.001)
- **Requested:** 2026-12-05: snort-G3 issue #91 batch 2 → attack.pcap, benign.pcap

### Exchange

12 of 40 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>10.26.3.39
  participant p1 as Server<br/>10.26.3.50
  p0->>p1: [1] 0.000 s TCP 50611 → 80 [SYN]
  p0->>p1: [4] 0.002 s HTTP POST /comment HTTP/1.1  (application/x-www-form-urle…
  p1-->>p0: [6] 0.004 s HTTP HTTP/1.1 302 Found
  p0->>p1: [11] 0.006 s TCP 50612 → 80 [SYN]
  p0->>p1: [14] 0.008 s HTTP GET /search?q=chrome+extension+development HTTP/1.1
  p1-->>p0: [16] 0.009 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [21] 0.012 s TCP 50613 → 80 [SYN]
  p0->>p1: [24] 0.014 s HTTP/JSON POST /v1/telemetry HTTP/1.1 , JSON (applicatio…
  p1-->>p0: [26] 0.015 s HTTP/JSON HTTP/1.1 201 Created , JSON (application/json)
  p0->>p1: [31] 0.018 s TCP 50614 → 80 [SYN]
  p0->>p1: [34] 0.020 s HTTP/JSON POST /v1/notes HTTP/1.1 , JSON (application/js…
  p1-->>p0: [36] 0.021 s HTTP/JSON HTTP/1.1 201 Created , JSON (application/json)
  Note over p0,p1: 28 more frame(s) not drawn, 28 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009", "0.01", "0.011", "0.012", "0.013", "0.014", "0.015", "0.016", "0.017", "0.018", "0.019", "0.02", "0.021", "0.022", "0.023"]
  y-axis "frames"
  bar [2, 1, 2, 1, 2, 2, 3, 1, 1, 2, 2, 2, 2, 1, 1, 2, 2, 2, 2, 1, 1, 2, 2, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 32
  "HTTP" : 4
  "HTTP/JSON" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:40 bytes:3948
  ip                                     frames:40 bytes:3948
    tcp                                  frames:40 bytes:3948
      http                               frames:8 bytes:2220
        urlencoded-form                  frames:1 bytes:368
        data-text-lines                  frames:1 bytes:131
        json                             frames:4 bytes:1328
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.26.3.39           <-> 10.26.3.50                16 1249 bytes      24 2699 bytes      40 3948 bytes     0.000000000         0.0235
```

Packets (`tshark -n -r benign.pcap`):

```text
    1   0.000000   10.26.3.39 → 10.26.3.50   TCP 54 50611 → 80 [SYN] Seq=0 Win=64240 Len=0
    2   0.000500   10.26.3.50 → 10.26.3.39   TCP 54 80 → 50611 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0
    3   0.001000   10.26.3.39 → 10.26.3.50   TCP 54 50611 → 80 [ACK] Seq=1 Ack=1 Win=64240 Len=0
    4   0.002000   10.26.3.39 → 10.26.3.50   HTTP 368 POST /comment HTTP/1.1  (application/x-www-form-urlencoded)
    5   0.002500   10.26.3.50 → 10.26.3.39   TCP 54 80 → 50611 [ACK] Seq=1 Ack=315 Win=64240 Len=0
    6   0.003500   10.26.3.50 → 10.26.3.39   HTTP 114 HTTP/1.1 302 Found 
    7   0.004000   10.26.3.39 → 10.26.3.50   TCP 54 50611 → 80 [ACK] Seq=315 Ack=61 Win=64240 Len=0
    8   0.004500   10.26.3.39 → 10.26.3.50   TCP 54 50611 → 80 [FIN, ACK] Seq=315 Ack=61 Win=64240 Len=0
    9   0.005000   10.26.3.50 → 10.26.3.39   TCP 54 80 → 50611 [FIN, ACK] Seq=61 Ack=316 Win=64240 Len=0
   10   0.005500   10.26.3.39 → 10.26.3.50   TCP 54 50611 → 80 [ACK] Seq=316 Ack=62 Win=64240 Len=0
   11   0.006000   10.26.3.39 → 10.26.3.50   TCP 54 50612 → 80 [SYN] Seq=0 Win=64240 Len=0
   12   0.006499   10.26.3.50 → 10.26.3.39   TCP 54 80 → 50612 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0
   13   0.006999   10.26.3.39 → 10.26.3.50   TCP 54 50612 → 80 [ACK] Seq=1 Ack=1 Win=64240 Len=0
   14   0.007999   10.26.3.39 → 10.26.3.50   HTTP 279 GET /search?q=chrome+extension+development HTTP/1.1 
   15   0.008499   10.26.3.50 → 10.26.3.39   TCP 54 80 → 50612 [ACK] Seq=1 Ack=226 Win=64240 Len=0
   16   0.009499   10.26.3.50 → 10.26.3.39   HTTP 131 HTTP/1.1 200 OK  (text/html)
   17   0.009999   10.26.3.39 → 10.26.3.50   TCP 54 50612 → 80 [ACK] Seq=226 Ack=78 Win=64240 Len=0
   18   0.010499   10.26.3.39 → 10.26.3.50   TCP 54 50612 → 80 [FIN, ACK] Seq=226 Ack=78 Win=64240 Len=0
   19   0.010999   10.26.3.50 → 10.26.3.39   TCP 54 80 → 50612 [FIN, ACK] Seq=78 Ack=227 Win=64240 Len=0
   20   0.011499   10.26.3.39 → 10.26.3.50   TCP 54 50612 → 80 [ACK] Seq=227 Ack=79 Win=64240 Len=0
   21   0.011999   10.26.3.39 → 10.26.3.50   TCP 54 50613 → 80 [SYN] Seq=0 Win=64240 Len=0
   22   0.012499   10.26.3.50 → 10.26.3.39   TCP 54 80 → 50613 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0
   23   0.012999   10.26.3.39 → 10.26.3.50   TCP 54 50613 → 80 [ACK] Seq=1 Ack=1 Win=64240 Len=0
   24   0.013999   10.26.3.39 → 10.26.3.50   HTTP/JSON 498 POST /v1/telemetry HTTP/1.1 , JSON (application/json)
   25   0.014499   10.26.3.50 → 10.26.3.39   TCP 54 80 → 50613 [ACK] Seq=1 Ack=445 Win=64240 Len=0
   26   0.015499   10.26.3.50 → 10.26.3.39   HTTP/JSON 178 HTTP/1.1 201 Created , JSON (application/json)
   27   0.015999   10.26.3.39 → 10.26.3.50   TCP 54 50613 → 80 [ACK] Seq=445 Ack=125 Win=64240 Len=0
   28   0.016499   10.26.3.39 → 10.26.3.50   TCP 54 50613 → 80 [FIN, ACK] Seq=445 Ack=125 Win=64240 Len=0
   29   0.016999   10.26.3.50 → 10.26.3.39   TCP 54 80 → 50613 [FIN, ACK] Seq=125 Ack=446 Win=64240 Len=0
   30   0.017499   10.26.3.39 → 10.26.3.50   TCP 54 50613 → 80 [ACK] Seq=446 Ack=126 Win=64240 Len=0
   31   0.017999   10.26.3.39 → 10.26.3.50   TCP 54 50614 → 80 [SYN] Seq=0 Win=64240 Len=0
   32   0.018499   10.26.3.50 → 10.26.3.39   TCP 54 80 → 50614 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0
   33   0.018999   10.26.3.39 → 10.26.3.50   TCP 54 50614 → 80 [ACK] Seq=1 Ack=1 Win=64240 Len=0
   34   0.019999   10.26.3.39 → 10.26.3.50   HTTP/JSON 474 POST /v1/notes HTTP/1.1 , JSON (application/json)
   35   0.020498   10.26.3.50 → 10.26.3.39   TCP 54 80 → 50614 [ACK] Seq=1 Ack=421 Win=64240 Len=0
   36   0.021498   10.26.3.50 → 10.26.3.39   HTTP/JSON 178 HTTP/1.1 201 Created , JSON (application/json)
   37   0.021998   10.26.3.39 → 10.26.3.50   TCP 54 50614 → 80 [ACK] Seq=421 Ack=125 Win=64240 Len=0
   38   0.022498   10.26.3.39 → 10.26.3.50   TCP 54 50614 → 80 [FIN, ACK] Seq=421 Ack=125 Win=64240 Len=0
   39   0.022998   10.26.3.50 → 10.26.3.39   TCP 54 80 → 50614 [FIN, ACK] Seq=125 Ack=422 Win=64240 Len=0
   40   0.023498   10.26.3.39 → 10.26.3.50   TCP 54 50614 → 80 [ACK] Seq=422 Ack=126 Win=64240 Len=0
```

</details>

## Mechanism: Malicious Chrome extension posting browsing history to a remote server (crafted) and benign browser/extension HTTP

**Who is who:** client = 10.26.3.39 (victim browser with the extension); server = 10.26.3.50 (collector on 9200 for attack; web servers on 80 for benign). Crafted traces: addresses are fixed by the generator.

nigamaviral/Malicious-Browser-Extension extension/background.js (sendPostRequest: XHR POST, Authorization Basic, Content-Type application/json;charset=UTF-8; createRecord -> /user/data/<userid>; getHistory -> /history/data/ with "url":["<ms>:   <url>"]); a cross-origin POST from an extension background page carries Origin: chrome-extension://<id>; credentials replaced by a lab placeholder.

### In this trace

Crafted (synthetic) by `python3 gen_ext.py benign` with wire.py frame builders: form POST with a web Origin, a search GET, an extension telemetry POST without page URLs, a JSON POST containing a URL from a web Origin.

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 3, "claim": "HTTP requests"},
  {"filter": "frame contains \"Origin: chrome-extension://\"", "min": 1, "claim": "near miss: extension POST without URLs"},
  {"filter": "frame contains \"search?q=\"", "min": 1, "claim": "ordinary search"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 40 frames (1..5000)
- PASS 'http.request' matches 4 frame(s), expected 3..∞ [claim: HTTP requests]
- PASS 'frame contains "Origin: chrome-extension://"' matches 1 frame(s), expected 1..∞ [claim: near miss: extension POST without URLs]
- PASS 'frame contains "search?q="' matches 1 frame(s), expected 1..∞ [claim: ordinary search]

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft benign.pcap"]
  s1["gen_ext.py in the tools container, no network"]
  s2[("out/benign.pcap")]
  s3["verify against expect.json: 5 checks, PASS"]
  s4["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — single-message protocol markers (interface UUID, opnum, command, header field); no runnable benign implementation of the attack tool is used, and the evidence policy asks for inert traces; timing, rate and segmentation are not claimed
- **Command:** `cyberlab craft <lab> benign.pcap --script gen_ext.py -- benign`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen_ext.py`](../gen_ext.py) | `48bf2af8738d3583…` | same |
| [`wire.py`](../wire.py) | `4e5cb3f7612143fa…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091345.chrome_ext_exfil`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> benign.pcap --script gen_ext.py -- benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen_ext.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `e223f15bac5e52cef7368c487b93efe2b45f0630ccf19f311be2ee315f62fa70`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace: regenerate or keep that trace first. The expectations still decide whether the rerun shows what this trace shows.
