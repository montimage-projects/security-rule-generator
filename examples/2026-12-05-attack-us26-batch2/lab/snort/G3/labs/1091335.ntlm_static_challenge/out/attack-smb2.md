# attack-smb2.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:04:19Z; regenerate with: cyberlab doc <lab> attack-smb2.pcap -->

(mode attack-smb2) — impacket fixed server challenge; SMB2 session setup.

| | |
|---|---|
| Mission | Forced SMB authentication to an impacket smbserver.py capture server (fixed NTLM challenge) |
| Standards | [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `1091335.ntlm_static_challenge` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:04:18Z |
| Frames | 64 (ether, pcap) |
| Duration | 0.057578 seconds (first packet 2026-12-05 21:04:02.468406 UTC) |
| Size | 12144 bytes |
| SHA-256 | `e2a4748ec15d898a93c6e7f91db0d1d9de10e3d75e5258fe1f990678856c1da4` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.28.0.2`** (lab service `generator`, built from `client-image/`) attacks **Victim `172.28.0.1`** (lab service `victim`, built from `server-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.28.0.2<br/>service generator<br/>built from client-image/"]
    n1["Victim<br/>172.28.0.1<br/>service victim<br/>built from server-image/"]
  end
  n0 -- "34 frames" --> n1
  n1 -- "30 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.28.0.2` | `82:b2:24:70:73:5f` | `generator` (built from `client-image/`) | 34 | 30 | Docker, while the lab ran |
| Victim | `172.28.0.1` | `26:1e:23:7c:d2:c8` | `victim` (built from `server-image/`) | 30 | 34 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1187](https://attack.mitre.org/techniques/T1187/) | Forced Authentication (attack.mitre.org, fetched 2026-12-05) |
| Other | — | fortra/impacket impacket/smbserver.py (SimpleSMBServer sets challenge "A"*16 -> 0xAA x 8 |
| Other | — | default b"A"*8 |
| Other | — | SMB1 non-extended 1122334455667788) and examples/smbserver.py, fetched 2026-12-05 |
| Other | — | lgandx/Responder Responder.conf (Challenge = Random since at least v2.3.3.9) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** the victim side is a real Samba smbclient authenticating (lab placeholder credentials) to a real impacket smbserver.py, the server attackers run to capture NTLMSSP exchanges

## What it contains

- **Protocol:** SMB2/3 and SMB1 on TCP 445
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091335
- **Mission scope:** lab traces for Snort 3 rule(s) 1091335 (issue #91 batch 2, group G3)
- **Requested:** 2026-12-05: snort-G3 issue #91 batch 2 → attack-smb2.pcap, attack-smb1.pcap

### Exchange

30 of 64 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.28.0.2
  participant p1 as Victim<br/>172.28.0.1
  p0->>p1: [1] 0.000 s TCP 48662 → 445 [SYN]
  p0->>p1: [4] 0.001 s SMB2 Negotiate Protocol Request
  p1-->>p0: [6] 0.002 s SMB2 Negotiate Protocol Response
  p0->>p1: [8] 0.002 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [9] 0.018 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSIN…
  p0->>p1: [10] 0.018 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: LAB\alice
  p1-->>p0: [11] 0.019 s SMB2 Session Setup Response
  p0->>p1: [12] 0.019 s SMB2 Tree Connect Request Tree: \\victim\SHARE
  p1-->>p0: [13] 0.020 s SMB2 Tree Connect Response
  p0->>p1: [14] 0.020 s SMB2 Create Request File:
  p1-->>p0: [15] 0.021 s SMB2 Create Response File:
  p0->>p1: [16] 0.021 s SMB2 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INF…
  p1-->>p0: [17] 0.023 s SMB2 Find Response SMB2_FIND_ID_BOTH_DIRECTORY_INFO Patt…
  p0->>p1: [18] 0.023 s SMB2 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INF…
  p1-->>p0: [19] 0.024 s SMB2 Find Response, Error: STATUS_NO_MORE_FILES SMB2_FIN…
  p0->>p1: [20] 0.024 s SMB2 Close Request File:
  p1-->>p0: [21] 0.024 s SMB2 Close Response
  p0->>p1: [22] 0.024 s SMB2 Create Request File:
  p1-->>p0: [23] 0.024 s SMB2 Create Response File:
  p0->>p1: [24] 0.025 s SMB2 GetInfo Request FS_INFO/FileFsSizeInformation File:
  p1-->>p0: [25] 0.025 s SMB2 GetInfo Response
  p0->>p1: [26] 0.025 s SMB2 Close Request File:
  p1-->>p0: [27] 0.026 s SMB2 Close Response
  p0->>p1: [28] 0.026 s SMB2 Tree Disconnect Request
  p1-->>p0: [29] 0.026 s SMB2 Tree Disconnect Response
  p0->>p1: [33] 0.050 s TCP 48666 → 445 [SYN]
  p0->>p1: [36] 0.050 s SMB2 Negotiate Protocol Request
  p1-->>p0: [38] 0.051 s SMB2 Negotiate Protocol Response
  p0->>p1: [40] 0.051 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [41] 0.052 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSI…
  Note over p0,p1: 34 more frame(s) not drawn, 14 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.002 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.002", "0.004", "0.006", "0.008", "0.01", "0.012", "0.014", "0.016", "0.018", "0.02", "0.022", "0.024", "0.026", "0.028", "0.03", "0.032", "0.034", "0.036", "0.038", "0.04", "0.042", "0.044", "0.046", "0.048", "0.05", "0.052", "0.054", "0.056"]
  y-axis "frames"
  bar [7, 1, 0, 0, 0, 0, 0, 0, 1, 5, 2, 5, 6, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 5, 5, 6, 11]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SMB2" : 48
  "TCP" : 16
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:64 bytes:11096
  ip                                     frames:64 bytes:11096
    tcp                                  frames:64 bytes:11096
      nbss                               frames:48 bytes:10008
        smb2                             frames:48 bytes:10008
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                30 5254 bytes      34 5842 bytes      64 11 kB         0.000000000         0.0576
```

Packets (first 40 of 64) (`tshark -n -r attack-smb2.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   TCP 74 48662 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707819951 TSecr=0 WS=1024
    2   0.000025   172.28.0.1 → 172.28.0.2   TCP 74 445 → 48662 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291969615 TSecr=707819951 WS=1024
    3   0.000041   172.28.0.2 → 172.28.0.1   TCP 66 48662 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707819951 TSecr=4291969615
    4   0.000677   172.28.0.2 → 172.28.0.1   SMB2 318 Negotiate Protocol Request
    5   0.000695   172.28.0.1 → 172.28.0.2   TCP 66 445 → 48662 [ACK] Seq=1 Ack=253 Win=65536 Len=0 TSval=4291969616 TSecr=707819952
    6   0.001565   172.28.0.1 → 172.28.0.2   SMB2 228 Negotiate Protocol Response
    7   0.001593   172.28.0.2 → 172.28.0.1   TCP 66 48662 → 445 [ACK] Seq=253 Ack=163 Win=64512 Len=0 TSval=707819953 TSecr=4291969617
    8   0.002188   172.28.0.2 → 172.28.0.1   SMB2 232 Session Setup Request, NTLMSSP_NEGOTIATE
    9   0.017592   172.28.0.1 → 172.28.0.2   SMB2 341 Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
   10   0.018320   172.28.0.2 → 172.28.0.1   SMB2 588 Session Setup Request, NTLMSSP_AUTH, User: LAB\alice
   11   0.019206   172.28.0.1 → 172.28.0.2   SMB2 151 Session Setup Response
   12   0.019311   172.28.0.2 → 172.28.0.1   SMB2 170 Tree Connect Request Tree: \\victim\SHARE
   13   0.019640   172.28.0.1 → 172.28.0.2   SMB2 150 Tree Connect Response
   14   0.019686   172.28.0.2 → 172.28.0.1   SMB2 191 Create Request File: 
   15   0.020821   172.28.0.1 → 172.28.0.2   SMB2 223 Create Response File: 
   16   0.020964   172.28.0.2 → 172.28.0.1   SMB2 168 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   17   0.022704   172.28.0.1 → 172.28.0.2   SMB2 270 Find Response SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   18   0.022853   172.28.0.2 → 172.28.0.1   SMB2 168 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   19   0.023625   172.28.0.1 → 172.28.0.2   SMB2 143 Find Response, Error: STATUS_NO_MORE_FILES SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   20   0.023717   172.28.0.2 → 172.28.0.1   SMB2 158 Close Request File: 
   21   0.023995   172.28.0.1 → 172.28.0.2   SMB2 194 Close Response
   22   0.024050   172.28.0.2 → 172.28.0.1   SMB2 191 Create Request File: 
   23   0.024488   172.28.0.1 → 172.28.0.2   SMB2 223 Create Response File: 
   24   0.024554   172.28.0.2 → 172.28.0.1   SMB2 175 GetInfo Request FS_INFO/FileFsSizeInformation File: 
   25   0.025347   172.28.0.1 → 172.28.0.2   SMB2 166 GetInfo Response
   26   0.025393   172.28.0.2 → 172.28.0.1   SMB2 158 Close Request File: 
   27   0.025972   172.28.0.1 → 172.28.0.2   SMB2 194 Close Response
   28   0.026021   172.28.0.2 → 172.28.0.1   SMB2 138 Tree Disconnect Request
   29   0.026496   172.28.0.1 → 172.28.0.2   SMB2 138 Tree Disconnect Response
   30   0.026533   172.28.0.2 → 172.28.0.1   TCP 66 48662 → 445 [FIN, ACK] Seq=1864 Ack=1630 Win=64512 Len=0 TSval=707819978 TSecr=4291969642
   31   0.026707   172.28.0.1 → 172.28.0.2   TCP 66 445 → 48662 [FIN, ACK] Seq=1630 Ack=1865 Win=65536 Len=0 TSval=4291969642 TSecr=707819978
   32   0.026747   172.28.0.2 → 172.28.0.1   TCP 66 48662 → 445 [ACK] Seq=1865 Ack=1631 Win=64512 Len=0 TSval=707819978 TSecr=4291969642
   33   0.049746   172.28.0.2 → 172.28.0.1   TCP 74 48666 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707820001 TSecr=0 WS=1024
   34   0.049766   172.28.0.1 → 172.28.0.2   TCP 74 445 → 48666 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291969665 TSecr=707820001 WS=1024
   35   0.049778   172.28.0.2 → 172.28.0.1   TCP 66 48666 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707820001 TSecr=4291969665
   36   0.049896   172.28.0.2 → 172.28.0.1   SMB2 174 Negotiate Protocol Request
   37   0.049901   172.28.0.1 → 172.28.0.2   TCP 66 445 → 48666 [ACK] Seq=1 Ack=109 Win=65536 Len=0 TSval=4291969665 TSecr=707820001
   38   0.050591   172.28.0.1 → 172.28.0.2   SMB2 228 Negotiate Protocol Response
   39   0.050616   172.28.0.2 → 172.28.0.1   TCP 66 48666 → 445 [ACK] Seq=109 Ack=163 Win=64512 Len=0 TSval=707820002 TSecr=4291969666
   40   0.051088   172.28.0.2 → 172.28.0.1   SMB2 232 Session Setup Request, NTLMSSP_NEGOTIATE
… 24 more
```

</details>

## Mechanism: Forced SMB authentication to an impacket smbserver.py capture server (fixed NTLM challenge)

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

the victim side is a real Samba smbclient authenticating (lab placeholder credentials) to a real impacket smbserver.py, the server attackers run to capture NTLMSSP exchanges.

### In this trace

_`mechanism.md` has no `## attack-smb2.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "ntlmssp.ntlmserverchallenge == aa:aa:aa:aa:aa:aa:aa:aa", "min": 1, "claim": "impacket fixed server challenge"},
  {"filter": "smb2.cmd == 1", "min": 2, "claim": "SMB2 session setup"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 64 frames (1..20000)
- PASS 'ntlmssp.ntlmserverchallenge == aa:aa:aa:aa:aa:aa:aa:aa' matches 2 frame(s), expected 1..∞ [claim: impacket fixed server challenge]
- PASS 'smb2.cmd == 1' matches 8 frame(s), expected 2..∞ [claim: SMB2 session setup]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-smb2"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-smb2.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack-smb2.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real client and server
- **Server/client:** victim python:3.12-slim + impacket 0.12.0 smbserver.py -smb2support; generator alpine:3.22 samba-client
- **Command:** `cyberlab run <lab> attack-smb2`
- **Environment:** `MODE=attack-smb2`, `PCAP=attack-smb2`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-smb2.pcap tcp port 445` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `sh /lab/run.sh` |
| victim | built from `server-image/Dockerfile` | `sh -c mkdir -p /srv/share && echo hello > /srv/share/readme.txt && smbserver.py -smb2support SHARE /srv/share` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-g3-1091335-ntlm-generator:latest` | `sha256:701211eb76bf` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-g3-1091335-ntlm-victim:latest` | `sha256:8185286beac6` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `alpine:3.22` | `` | — |  |
| base `python:3.12-slim` | `sha256:ff710677e697` | `python@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `4ba335ca20f9e447…` | same |
| [`client-image/Dockerfile`](../client-image/Dockerfile) | `4b6049b975ccf436…` | same |
| [`gen/run.sh`](../gen/run.sh) | `8d84ee8df01771f3…` | same |
| [`server-image/Dockerfile`](../server-image/Dockerfile) | `c792aed66bcfaf90…` | same |

Generator output (last 7 lines of [`attack-smb2.generator.log`](attack-smb2.generator.log)):

```text
  readme.txt                         AN        6  Sat Dec  5 21:03:54 2026

		148529400 blocks of size 1024. 14851044 blocks available
  readme.txt                         AN        6  Sat Dec  5 21:03:54 2026

		148529400 blocks of size 1024. 14851044 blocks available
done attack-smb2
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091335.ntlm_static_challenge`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-smb2` with the copy as `<lab-dir>`. It regenerates `out/attack-smb2.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
