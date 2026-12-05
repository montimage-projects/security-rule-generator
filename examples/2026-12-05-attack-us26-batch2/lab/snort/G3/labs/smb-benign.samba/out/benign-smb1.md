# benign-smb1.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:57:39Z; regenerate with: cyberlab doc <lab> benign-smb1.pcap -->

(mode benign-smb1) — SMB1 session setup; no TRANS2 secondary; file access.

| | |
|---|---|
| Mission | Ordinary SMB file and RPC use against a Samba server (benign for every SMB rule of G3) |
| Standards | [T1033](https://attack.mitre.org/techniques/T1033/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/), [T1210](https://attack.mitre.org/techniques/T1210/), [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `smb-benign.samba` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:57:38Z |
| Frames | 93 (ether, pcap) |
| Duration | 0.407370 seconds (first packet 2026-12-05 20:57:34.255081 UTC) |
| Size | 17959 bytes |
| SHA-256 | `10f7a6ebbba6dde003fc9c3fa444050a5cd8c256e4646d5eeb1233909df1b90a` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.28.0.2`** (lab service `generator`, built from `client-image/`) talks to **Server `172.28.0.1`** (lab service `victim`, built from `server-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.28.0.2<br/>service generator<br/>built from client-image/"]
    n1["Server<br/>172.28.0.1<br/>service victim<br/>built from server-image/"]
  end
  n0 -- "48 frames" --> n1
  n1 -- "45 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.28.0.2` | `62:4a:cd:74:b4:1e` | `generator` (built from `client-image/`) | 48 | 45 | Docker, while the lab ran |
| Server | `172.28.0.1` | `26:8b:e0:03:73:99` | `victim` (built from `server-image/`) | 45 | 48 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1033](https://attack.mitre.org/techniques/T1033/) | benign counterpart for |
| ATT&CK technique | [T1569.002](https://attack.mitre.org/techniques/T1569/002/) | — |
| ATT&CK technique | [T1210](https://attack.mitre.org/techniques/T1210/) | — |
| ATT&CK technique | [T1187](https://attack.mitre.org/techniques/T1187/) | rules |
| Other | — | MS-SMB2, MS-CIFS |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** real smbclient, rpcclient and net rpc against Samba: share listing, file get/put, srvsvc/lsarpc/samr queries, svcctl service listing

## What it contains

- **Protocol:** SMB2/3 and SMB1 on TCP 445
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091305, 1091306, 1091310, 1091311, 1091315, 1091316, 1091335
- **Mission scope:** lab traces for Snort 3 rule(s) 1091305, 1091306, 1091310, 1091311, 1091315, 1091316, 1091335 (issue #91 batch 2, group G3)
- **Requested:** 2026-12-05: snort-G3 issue #91 batch 2 → benign-smb2.pcap, benign-smb1.pcap

### Exchange

30 of 93 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.28.0.2
  participant p1 as Server<br/>172.28.0.1
  p0->>p1: [1] 0.000 s TCP 53402 → 445 [SYN]
  p0->>p1: [4] 0.000 s SMB Negotiate Protocol Request
  p1-->>p0: [6] 0.002 s SMB Negotiate Protocol Response
  p0->>p1: [8] 0.002 s SMB Session Setup AndX Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [9] 0.003 s SMB Session Setup AndX Response, NTLMSSP_CHALLENGE, Error…
  p0->>p1: [10] 0.003 s SMB Session Setup AndX Request, NTLMSSP_AUTH, User: LAB\…
  p1-->>p0: [11] 0.004 s SMB Session Setup AndX Response
  p0->>p1: [12] 0.005 s SMB Tree Connect AndX Request, Path: \\VICTIM\IPC$
  p1-->>p0: [13] 0.005 s SMB Tree Connect AndX Response
  p0->>p1: [14] 0.005 s SMB Trans2 Request, GET_DFS_REFERRAL, File: \victim\shar…
  p1-->>p0: [15] 0.006 s SMB Trans2 Response, GET_DFS_REFERRAL, Error: STATUS_NOT…
  p0->>p1: [16] 0.006 s SMB Tree Disconnect Request
  p1-->>p0: [17] 0.006 s SMB Tree Disconnect Response
  p0->>p1: [18] 0.006 s SMB Tree Connect AndX Request, Path: \\VICTIM\SHARED
  p1-->>p0: [19] 0.006 s SMB Tree Connect AndX Response
  p0->>p1: [20] 0.007 s SMB Trans2 Request, FIND_FIRST2, Pattern: \*
  p1-->>p0: [21] 0.007 s SMB Trans2 Response, FIND_FIRST2, Files: . .. reports
  p0->>p1: [22] 0.007 s SMB Trans2 Request, QUERY_FS_INFO, Query Full FS Size In…
  p1-->>p0: [23] 0.008 s SMB Trans2 Response, QUERY_FS_INFO
  p0->>p1: [24] 0.008 s SMB NT Create AndX Request, Path: \reports
  p1-->>p0: [25] 0.008 s SMB NT Create AndX Response, FID: 0x8622
  p0->>p1: [26] 0.008 s SMB Close Request, FID: 0x8622
  p1-->>p0: [27] 0.008 s SMB Close Response, FID: 0x8622
  p0->>p1: [28] 0.008 s SMB NT Create AndX Request, Path: \reports\q3.txt
  p1-->>p0: [29] 0.008 s SMB NT Create AndX Response, FID: 0xf1b5
  p0->>p1: [30] 0.011 s SMB Trans2 Request, QUERY_FILE_INFO, FID: 0xf1b5, Query …
  p1-->>p0: [31] 0.011 s SMB Trans2 Response, FID: 0xf1b5, QUERY_FILE_INFO
  p0->>p1: [32] 0.011 s SMB Read AndX Request, FID: 0xf1b5, 11 bytes at offset 0
  p1-->>p0: [33] 0.011 s SMB Read AndX Response, FID: 0xf1b5, 11 bytes
  p0->>p1: [34] 0.011 s SMB Close Request, FID: 0xf1b5
  Note over p0,p1: 63 more frame(s) not drawn, 19 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.02 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.02", "0.04", "0.06", "0.08", "0.1", "0.12", "0.14", "0.16", "0.18", "0.2", "0.22", "0.24", "0.26", "0.28", "0.3", "0.32", "0.34", "0.36", "0.38", "0.4"]
  y-axis "frames"
  bar [50, 0, 5, 11, 0, 1, 3, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 13]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SMB" : 43
  "TCP" : 21
  "SMB2" : 21
  "DCERPC" : 4
  "SRVSVC" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:93 bytes:16447
  ip                                     frames:93 bytes:16447
    tcp                                  frames:93 bytes:16447
      nbss                               frames:72 bytes:15029
        smb                              frames:43 bytes:7753
        smb2                             frames:29 bytes:7276
          dcerpc                         frames:8 bytes:2552
            srvsvc                       frames:4 bytes:1392
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                45 8544 bytes      48 7903 bytes      93 16 kB         0.000000000         0.4074
```

Packets (first 40 of 93) (`tshark -n -r benign-smb1.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   TCP 74 53402 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707431738 TSecr=0 WS=1024
    2   0.000014   172.28.0.1 → 172.28.0.2   TCP 74 445 → 53402 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291581402 TSecr=707431738 WS=1024
    3   0.000025   172.28.0.2 → 172.28.0.1   TCP 66 53402 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707431738 TSecr=4291581402
    4   0.000216   172.28.0.2 → 172.28.0.1   SMB 132 Negotiate Protocol Request
    5   0.000221   172.28.0.1 → 172.28.0.2   TCP 66 445 → 53402 [ACK] Seq=1 Ack=67 Win=65536 Len=0 TSval=4291581402 TSecr=707431738
    6   0.001737   172.28.0.1 → 172.28.0.2   SMB 229 Negotiate Protocol Response
    7   0.001764   172.28.0.2 → 172.28.0.1   TCP 66 53402 → 445 [ACK] Seq=67 Ack=164 Win=64512 Len=0 TSval=707431740 TSecr=4291581404
    8   0.002208   172.28.0.2 → 172.28.0.1   SMB 226 Session Setup AndX Request, NTLMSSP_NEGOTIATE
    9   0.002709   172.28.0.1 → 172.28.0.2   SMB 386 Session Setup AndX Response, NTLMSSP_CHALLENGE, Error: STATUS_MORE_PROCESSING_REQUIRED
   10   0.003053   172.28.0.2 → 172.28.0.1   SMB 610 Session Setup AndX Request, NTLMSSP_AUTH, User: LAB\alice
   11   0.004343   172.28.0.1 → 172.28.0.2   SMB 200 Session Setup AndX Response
   12   0.004545   172.28.0.2 → 172.28.0.1   SMB 146 Tree Connect AndX Request, Path: \\VICTIM\IPC$
   13   0.005139   172.28.0.1 → 172.28.0.2   SMB 126 Tree Connect AndX Response
   14   0.005238   172.28.0.2 → 172.28.0.1   SMB 170 Trans2 Request, GET_DFS_REFERRAL, File: \victim\shared
   15   0.005571   172.28.0.1 → 172.28.0.2   SMB 105 Trans2 Response, GET_DFS_REFERRAL, Error: STATUS_NOT_FOUND
   16   0.005693   172.28.0.2 → 172.28.0.1   SMB 105 Tree Disconnect Request
   17   0.005790   172.28.0.1 → 172.28.0.2   SMB 105 Tree Disconnect Response
   18   0.005888   172.28.0.2 → 172.28.0.1   SMB 152 Tree Connect AndX Request, Path: \\VICTIM\SHARED
   19   0.006396   172.28.0.1 → 172.28.0.2   SMB 132 Tree Connect AndX Response
   20   0.006539   172.28.0.2 → 172.28.0.1   SMB 158 Trans2 Request, FIND_FIRST2, Pattern: \*
   21   0.007257   172.28.0.1 → 172.28.0.2   SMB 442 Trans2 Response, FIND_FIRST2, Files: . .. reports
   22   0.007444   172.28.0.2 → 172.28.0.1   SMB 142 Trans2 Request, QUERY_FS_INFO, Query Full FS Size Info
   23   0.007564   172.28.0.1 → 172.28.0.2   SMB 158 Trans2 Response, QUERY_FS_INFO
   24   0.007672   172.28.0.2 → 172.28.0.1   SMB 174 NT Create AndX Request, Path: \reports
   25   0.007730   172.28.0.1 → 172.28.0.2   SMB 173 NT Create AndX Response, FID: 0x8622
   26   0.007906   172.28.0.2 → 172.28.0.1   SMB 111 Close Request, FID: 0x8622
   27   0.007923   172.28.0.1 → 172.28.0.2   SMB 105 Close Response, FID: 0x8622
   28   0.008013   172.28.0.2 → 172.28.0.1   SMB 188 NT Create AndX Request, Path: \reports\q3.txt
   29   0.008245   172.28.0.1 → 172.28.0.2   SMB 173 NT Create AndX Response, FID: 0xf1b5
   30   0.010939   172.28.0.2 → 172.28.0.1   SMB 142 Trans2 Request, QUERY_FILE_INFO, FID: 0xf1b5, Query File All Info
   31   0.011014   172.28.0.1 → 172.28.0.2   SMB 232 Trans2 Response, FID: 0xf1b5, QUERY_FILE_INFO
   32   0.011082   172.28.0.2 → 172.28.0.1   SMB 129 Read AndX Request, FID: 0xf1b5, 11 bytes at offset 0
   33   0.011278   172.28.0.1 → 172.28.0.2   SMB 141 Read AndX Response, FID: 0xf1b5, 11 bytes
   34   0.011325   172.28.0.2 → 172.28.0.1   SMB 111 Close Request, FID: 0xf1b5
   35   0.011364   172.28.0.1 → 172.28.0.2   SMB 105 Close Response, FID: 0xf1b5
   36   0.011411   172.28.0.2 → 172.28.0.1   SMB 196 NT Create AndX Request, Path: \reports\notes1.txt
   37   0.011814   172.28.0.1 → 172.28.0.2   SMB 173 NT Create AndX Response, FID: 0xef5f
   38   0.011863   172.28.0.2 → 172.28.0.1   SMB 147 Write AndX Request, FID: 0xef5f, 13 bytes at offset 0
   39   0.011963   172.28.0.1 → 172.28.0.2   SMB 117 Write AndX Response, FID: 0xef5f, 13 bytes
   40   0.011995   172.28.0.2 → 172.28.0.1   SMB 111 Close Request, FID: 0xef5f
… 53 more
```

</details>

## Mechanism: Ordinary SMB file and RPC use against a Samba server (benign for every SMB rule of G3)

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

real smbclient, rpcclient and net rpc against Samba: share listing, file get/put, srvsvc/lsarpc/samr queries, svcctl service listing.

### In this trace

_`mechanism.md` has no `## benign-smb1.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "smb.cmd == 0x73", "min": 1, "claim": "SMB1 session setup"},
  {"filter": "smb.cmd == 0x33", "max": 0, "claim": "no TRANS2 secondary"},
  {"filter": "smb.cmd == 0x2e || smb.cmd == 0xa2", "min": 1, "claim": "file access"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 93 frames (1..20000)
- PASS 'smb.cmd == 0x73' matches 4 frame(s), expected 1..∞ [claim: SMB1 session setup]
- PASS 'smb.cmd == 0x33' matches 0 frame(s), expected 0..0 [claim: no TRANS2 secondary]
- PASS 'smb.cmd == 0x2e || smb.cmd == 0xa2' matches 8 frame(s), expected 1..∞ [claim: file access]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign-smb1"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign-smb1.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/benign-smb1.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real client and server
- **Server/client:** victim alpine:3.22 samba; generator alpine:3.22 samba-client + samba-common-tools
- **Command:** `cyberlab run <lab> benign-smb1`
- **Environment:** `MODE=benign-smb1`, `PCAP=benign-smb1`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign-smb1.pcap tcp port 445 or tcp port 139` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `sh /lab/run.sh` |
| victim | built from `server-image/Dockerfile` | `sh /srv/start.sh` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-g3-smb-benign-generator:latest` | `sha256:4d6b23e5b90b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-g3-smb-benign-victim:latest` | `sha256:d2cc7e262968` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `alpine:3.22` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `b5da332bbb7c94d0…` | same |
| [`client-image/Dockerfile`](../client-image/Dockerfile) | `6285f496c0e7105b…` | same |
| [`gen/run.sh`](../gen/run.sh) | `8cce4059770cdb75…` | same |
| [`server-image/Dockerfile`](../server-image/Dockerfile) | `ce9d0dc23b437339…` | same |
| [`server-image/smb.conf`](../server-image/smb.conf) | `9feed113e29780e1…` | same |
| [`server-image/start.sh`](../server-image/start.sh) | `cade28ce595dee31…` | same |

Generator output (last 15 lines of [`benign-smb1.generator.log`](benign-smb1.generator.log)):

```text

		3937374564 blocks of size 1024. 1878019208 blocks available
	AB6A6286EDF7   Wk Sv PrQ Unx NT SNT Samba 4.21.9
	platform_id     :	500
	os version      :	6.1
	server type     :	0x809a03
netname: shared
	remark:	
	path:	C:\srv\shared
	password:	
netname: IPC$
	remark:	IPC Service (Samba 4.21.9)
	path:	C:\tmp
	password:	
done benign-smb1
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`smb-benign.samba`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign-smb1` with the copy as `<lab-dir>`. It regenerates `out/benign-smb1.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
