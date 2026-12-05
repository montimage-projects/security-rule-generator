# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:51:38Z; regenerate with: cyberlab doc <lab> attack.pcap -->

CreateRecord POST and a history POST carrying visited search URLs (mode attack).

| | |
|---|---|
| Mission | Malicious Chrome extension posting browsing history to a remote server (crafted) and benign browser/extension HTTP |
| Standards | [T1176.001](https://attack.mitre.org/techniques/T1176/001/), [T1176](https://attack.mitre.org/techniques/T1176/) |
| Lab | `1091345.chrome_ext_exfil` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T20:51:16Z |
| Frames | 20 (ether, pcap) |
| Duration | 0.011499 seconds (first packet 2025-12-05 16:00:00.000500 UTC) |
| Size | 3049 bytes |
| SHA-256 | `681f7a9d34280bd0496206adb82f6b9942bbff2f101b6255dab83770215a5955` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `10.26.3.39`**; **Server `10.26.3.50`**. The trace is crafted: the generator wrote these addresses, and no host or network was involved.

```mermaid
flowchart LR
  subgraph net["crafted trace: addresses written by the generator, no network used"]
    n0["Client<br/>10.26.3.39"]
    n1["Server<br/>10.26.3.50"]
  end
  n0 -- "12 frames" --> n1
  n1 -- "8 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `10.26.3.39` | `02:00:00:00:00:01` | — | 12 | 8 | `Roles:` line in mechanism.md |
| Server | `10.26.3.50` | `02:00:00:00:00:02` | — | 8 | 12 | `Roles:` line in mechanism.md |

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

6 of 20 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>10.26.3.39
  participant p1 as Server<br/>10.26.3.50
  p0->>p1: [1] 0.000 s TCP 50601 → 9200 [SYN]
  p0->>p1: [4] 0.002 s HTTP/JSON POST /user/data/3fa17c9b0e4d5a8c2b6e1f07d9c3a5e…
  p1->>p0: [6] 0.004 s HTTP/JSON HTTP/1.1 201 Created , JSON (application/json)
  p0->>p1: [11] 0.006 s TCP 50602 → 9200 [SYN]
  p0->>p1: [14] 0.008 s HTTP/JSON POST /history/data/ HTTP/1.1 , JSON (applicati…
  p1->>p0: [16] 0.009 s HTTP/JSON HTTP/1.1 201 Created , JSON (application/json)
  Note over p0,p1: 14 more frame(s) not drawn, 14 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009", "0.01", "0.011"]
  y-axis "frames"
  bar [2, 1, 2, 1, 2, 2, 3, 1, 1, 2, 2, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 16
  "HTTP/JSON" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:20 bytes:2705
  ip                                     frames:20 bytes:2705
    tcp                                  frames:20 bytes:2705
      http                               frames:4 bytes:1841
        json                             frames:4 bytes:1841
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.26.3.39           <-> 10.26.3.50                 8 680 bytes      12 2025 bytes      20 2705 bytes     0.000000000         0.0115
```

Packets (`tshark -n -r attack.pcap`):

```text
    1   0.000000   10.26.3.39 → 10.26.3.50   TCP 54 50601 → 9200 [SYN] Seq=0 Win=64240 Len=0
    2   0.000500   10.26.3.50 → 10.26.3.39   TCP 54 9200 → 50601 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0
    3   0.001000   10.26.3.39 → 10.26.3.50   TCP 54 50601 → 9200 [ACK] Seq=1 Ack=1 Win=64240 Len=0
    4   0.002000   10.26.3.39 → 10.26.3.50   HTTP/JSON 731 POST /user/data/3fa17c9b0e4d5a8c2b6e1f07d9c3a5e8 HTTP/1.1 , JSON (application/json)
    5   0.002500   10.26.3.50 → 10.26.3.39   TCP 54 9200 → 50601 [ACK] Seq=1 Ack=678 Win=64240 Len=0
    6   0.003500   10.26.3.50 → 10.26.3.39   HTTP/JSON 178 HTTP/1.1 201 Created , JSON (application/json)
    7   0.004000   10.26.3.39 → 10.26.3.50   TCP 54 50601 → 9200 [ACK] Seq=678 Ack=125 Win=64240 Len=0
    8   0.004500   10.26.3.39 → 10.26.3.50   TCP 54 50601 → 9200 [FIN, ACK] Seq=678 Ack=125 Win=64240 Len=0
    9   0.005000   10.26.3.50 → 10.26.3.39   TCP 54 9200 → 50601 [FIN, ACK] Seq=125 Ack=679 Win=64240 Len=0
   10   0.005500   10.26.3.39 → 10.26.3.50   TCP 54 50601 → 9200 [ACK] Seq=679 Ack=126 Win=64240 Len=0
   11   0.006000   10.26.3.39 → 10.26.3.50   TCP 54 50602 → 9200 [SYN] Seq=0 Win=64240 Len=0
   12   0.006499   10.26.3.50 → 10.26.3.39   TCP 54 9200 → 50602 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0
   13   0.006999   10.26.3.39 → 10.26.3.50   TCP 54 50602 → 9200 [ACK] Seq=1 Ack=1 Win=64240 Len=0
   14   0.007999   10.26.3.39 → 10.26.3.50   HTTP/JSON 754 POST /history/data/ HTTP/1.1 , JSON (application/json)
   15   0.008499   10.26.3.50 → 10.26.3.39   TCP 54 9200 → 50602 [ACK] Seq=1 Ack=701 Win=64240 Len=0
   16   0.009499   10.26.3.50 → 10.26.3.39   HTTP/JSON 178 HTTP/1.1 201 Created , JSON (application/json)
   17   0.009999   10.26.3.39 → 10.26.3.50   TCP 54 50602 → 9200 [ACK] Seq=701 Ack=125 Win=64240 Len=0
   18   0.010499   10.26.3.39 → 10.26.3.50   TCP 54 50602 → 9200 [FIN, ACK] Seq=701 Ack=125 Win=64240 Len=0
   19   0.010999   10.26.3.50 → 10.26.3.39   TCP 54 9200 → 50602 [FIN, ACK] Seq=125 Ack=702 Win=64240 Len=0
   20   0.011499   10.26.3.39 → 10.26.3.50   TCP 54 50602 → 9200 [ACK] Seq=702 Ack=126 Win=64240 Len=0
```

</details>

## Mechanism: Malicious Chrome extension posting browsing history to a remote server (crafted) and benign browser/extension HTTP

**Who is who:** client = 10.26.3.39 (victim browser with the extension); server = 10.26.3.50 (collector on 9200 for attack; web servers on 80 for benign). Crafted traces: addresses are fixed by the generator.

nigamaviral/Malicious-Browser-Extension extension/background.js (sendPostRequest: XHR POST, Authorization Basic, Content-Type application/json;charset=UTF-8; createRecord -> /user/data/<userid>; getHistory -> /history/data/ with "url":["<ms>:   <url>"]); a cross-origin POST from an extension background page carries Origin: chrome-extension://<id>; credentials replaced by a lab placeholder.

### In this trace

Crafted (synthetic) by `python3 gen_ext.py attack` with wire.py frame builders: createRecord POST and a history POST carrying visited search URLs.

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "frame contains \"Origin: chrome-extension://\"", "min": 2, "claim": "extension-origin POSTs"},
  {"filter": "frame contains \"search?q=\"", "min": 1, "claim": "search URLs forwarded"},
  {"filter": "tcp.dstport == 9200", "min": 1, "claim": "collector port"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 20 frames (1..5000)
- PASS 'frame contains "Origin: chrome-extension://"' matches 2 frame(s), expected 2..∞ [claim: extension-origin POSTs]
- PASS 'frame contains "search?q="' matches 1 frame(s), expected 1..∞ [claim: search URLs forwarded]
- PASS 'tcp.dstport == 9200' matches 12 frame(s), expected 1..∞ [claim: collector port]

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft attack.pcap"]
  s1["gen_ext.py in the tools container, no network"]
  s2[("out/attack.pcap")]
  s3["verify against expect.json: 5 checks, PASS"]
  s4["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — single-message protocol markers (interface UUID, opnum, command, header field); no runnable benign implementation of the attack tool is used, and the evidence policy asks for inert traces; timing, rate and segmentation are not claimed
- **Command:** `cyberlab craft <lab> attack.pcap --script gen_ext.py -- attack`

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
3. Run `cyberlab craft <lab-dir> attack.pcap --script gen_ext.py -- attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen_ext.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `681f7a9d34280bd0496206adb82f6b9942bbff2f101b6255dab83770215a5955`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace: regenerate or keep that trace first. The expectations still decide whether the rerun shows what this trace shows.
