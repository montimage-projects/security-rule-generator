# benign-smb2.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:57:24Z; regenerate with: cyberlab doc <lab> benign-smb2.pcap -->

(mode benign-smb2) — NTLM challenge from Samba; random challenge; file and pipe opens; RPC requests over SMB.

| | |
|---|---|
| Mission | Ordinary SMB file and RPC use against a Samba server (benign for every SMB rule of G3) |
| Standards | [T1033](https://attack.mitre.org/techniques/T1033/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/), [T1210](https://attack.mitre.org/techniques/T1210/), [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `smb-benign.samba` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:57:23Z |
| Frames | 259 (ether, pcap) |
| Duration | 0.628060 seconds (first packet 2026-12-05 20:57:18.616236 UTC) |
| Size | 56481 bytes |
| SHA-256 | `5ba30e775b653910e4a3dd06b2ebb81505ea08ae932b1da2cf7ac1802f9f05a2` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.29.0.2`** (lab service `generator`, built from `client-image/`) talks to **Server `172.29.0.1`** (lab service `victim`, built from `server-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.29.0.2<br/>service generator<br/>built from client-image/"]
    n1["Server<br/>172.29.0.1<br/>service victim<br/>built from server-image/"]
  end
  n0 -- "134 frames" --> n1
  n1 -- "125 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.29.0.2` | `5e:29:d5:8d:d9:eb` | `generator` (built from `client-image/`) | 134 | 125 | Docker, while the lab ran |
| Server | `172.29.0.1` | `a2:b3:78:03:14:f7` | `victim` (built from `server-image/`) | 125 | 134 | Docker, while the lab ran |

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

30 of 259 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.29.0.2
  participant p1 as Server<br/>172.29.0.1
  p0->>p1: [1] 0.000 s TCP 56764 → 445 [SYN]
  p0->>p1: [4] 0.001 s SMB2 Negotiate Protocol Request
  p1-->>p0: [6] 0.002 s SMB2 Negotiate Protocol Response
  p0->>p1: [8] 0.003 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [9] 0.003 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSIN…
  p0->>p1: [10] 0.004 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: LAB\alice
  p1-->>p0: [11] 0.006 s SMB2 Session Setup Response
  p0->>p1: [12] 0.006 s SMB2 Tree Connect Request Tree: \\victim\IPC$
  p1-->>p0: [13] 0.007 s SMB2 Tree Connect Response
  p0->>p1: [14] 0.007 s SMB2 Create Request File: srvsvc
  p1-->>p0: [16] 0.082 s SMB2 Create Response File: srvsvc
  p0->>p1: [17] 0.082 s DCERPC Bind: call_id: 1, Fragment: Single, 2 context ite…
  p1-->>p0: [19] 0.083 s SMB2 Ioctl Response, Error: STATUS_PENDING
  p1-->>p0: [21] 0.307 s DCERPC Bind_ack: call_id: 1, Fragment: Single, max_xmit:…
  p0->>p1: [23] 0.309 s SRVSVC NetShareEnumAll request
  p1-->>p0: [24] 0.310 s SMB2 Ioctl Response, Error: STATUS_PENDING
  p1-->>p0: [25] 0.311 s SRVSVC NetShareEnumAll response
  p0->>p1: [27] 0.311 s SMB2 Close Request File: srvsvc
  p1-->>p0: [28] 0.311 s SMB2 Close Response
  p0->>p1: [29] 0.312 s SMB2 Tree Disconnect Request
  p1-->>p0: [30] 0.312 s SMB2 Tree Disconnect Response
  p0->>p1: [34] 0.336 s TCP 56778 → 445 [SYN]
  p0->>p1: [37] 0.336 s SMB2 Negotiate Protocol Request
  p1-->>p0: [39] 0.338 s SMB2 Negotiate Protocol Response
  p0->>p1: [41] 0.338 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [42] 0.338 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSI…
  p0->>p1: [43] 0.338 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: LAB\alice
  p1-->>p0: [44] 0.341 s SMB2 Session Setup Response
  p0->>p1: [45] 0.341 s SMB2 Tree Connect Request Tree: \\victim\IPC$
  p1-->>p0: [46] 0.341 s SMB2 Tree Connect Response
  Note over p0,p1: 229 more frame(s) not drawn, 46 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6"]
  y-axis "frames"
  bar [15, 4, 1, 0, 0, 0, 61, 30, 23, 32, 19, 48, 26]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SMB2" : 146
  "TCP" : 51
  "DCERPC" : 18
  "LSARPC" : 14
  "SAMR" : 14
  "SRVSVC" : 8
  "SVCCTL" : 8
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:259 bytes:52313
  ip                                     frames:259 bytes:52313
    tcp                                  frames:259 bytes:52313
      nbss                               frames:208 bytes:48867
        smb2                             frames:208 bytes:48867
          dcerpc                         frames:62 bytes:17296
            srvsvc                       frames:8 bytes:2760
            lsarpc                       frames:14 bytes:3468
            samr                         frames:14 bytes:3540
            svcctl                       frames:8 bytes:2308
          data                           frames:2 bytes:356
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.29.0.2           <-> 172.29.0.1               125 26 kB         134 25 kB         259 52 kB         0.000000000         0.6281
```

Packets (first 40 of 259) (`tshark -n -r benign-smb2.pcap`):

```text
    1   0.000000   172.29.0.2 → 172.29.0.1   TCP 74 56764 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321802123 TSecr=0 WS=1024
    2   0.000019   172.29.0.1 → 172.29.0.2   TCP 74 445 → 56764 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684596440 TSecr=2321802123 WS=1024
    3   0.000030   172.29.0.2 → 172.29.0.1   TCP 66 56764 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321802123 TSecr=684596440
    4   0.000576   172.29.0.2 → 172.29.0.1   SMB2 318 Negotiate Protocol Request
    5   0.000582   172.29.0.1 → 172.29.0.2   TCP 66 445 → 56764 [ACK] Seq=1 Ack=253 Win=65536 Len=0 TSval=684596441 TSecr=2321802124
    6   0.002260   172.29.0.1 → 172.29.0.2   SMB2 354 Negotiate Protocol Response
    7   0.002281   172.29.0.2 → 172.29.0.1   TCP 66 56764 → 445 [ACK] Seq=253 Ack=289 Win=64512 Len=0 TSval=2321802125 TSecr=684596442
    8   0.002695   172.29.0.2 → 172.29.0.1   SMB2 232 Session Setup Request, NTLMSSP_NEGOTIATE
    9   0.003028   172.29.0.1 → 172.29.0.2   SMB2 357 Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
   10   0.003518   172.29.0.2 → 172.29.0.1   SMB2 616 Session Setup Request, NTLMSSP_AUTH, User: LAB\alice
   11   0.005979   172.29.0.1 → 172.29.0.2   SMB2 171 Session Setup Response
   12   0.006162   172.29.0.2 → 172.29.0.1   SMB2 168 Tree Connect Request Tree: \\victim\IPC$
   13   0.006694   172.29.0.1 → 172.29.0.2   SMB2 150 Tree Connect Response
   14   0.006927   172.29.0.2 → 172.29.0.1   SMB2 202 Create Request File: srvsvc
   15   0.047306   172.29.0.1 → 172.29.0.2   TCP 66 445 → 56764 [ACK] Seq=769 Ack=1207 Win=65536 Len=0 TSval=684596488 TSecr=2321802130
   16   0.081521   172.29.0.1 → 172.29.0.2   SMB2 222 Create Response File: srvsvc
   17   0.082084   172.29.0.2 → 172.29.0.1   DCERPC 306 Bind: call_id: 1, Fragment: Single, 2 context items: SRVSVC V3.0 (32bit NDR), SRVSVC V3.0 (6cb71c2c-9812-4540-0300-000000000000)
   18   0.082093   172.29.0.1 → 172.29.0.2   TCP 66 445 → 56764 [ACK] Seq=925 Ack=1447 Win=65536 Len=0 TSval=684596522 TSecr=2321802205
   19   0.083223   172.29.0.1 → 172.29.0.2   SMB2 143 Ioctl Response, Error: STATUS_PENDING
   20   0.124312   172.29.0.2 → 172.29.0.1   TCP 66 56764 → 445 [ACK] Seq=1447 Ack=1002 Win=64512 Len=0 TSval=2321802248 TSecr=684596523
   21   0.306915   172.29.0.1 → 172.29.0.2   DCERPC 274 Bind_ack: call_id: 1, Fragment: Single, max_xmit: 4280 max_recv: 4280, 2 results: Acceptance, Negotiate ACK
   22   0.306970   172.29.0.2 → 172.29.0.1   TCP 66 56764 → 445 [ACK] Seq=1447 Ack=1210 Win=64512 Len=0 TSval=2321802430 TSecr=684596747
   23   0.308689   172.29.0.2 → 172.29.0.1   SRVSVC 278 NetShareEnumAll request
   24   0.309898   172.29.0.1 → 172.29.0.2   SMB2 143 Ioctl Response, Error: STATUS_PENDING
   25   0.311005   172.29.0.1 → 172.29.0.2   SRVSVC 406 NetShareEnumAll response
   26   0.311035   172.29.0.2 → 172.29.0.1   TCP 66 56764 → 445 [ACK] Seq=1659 Ack=1627 Win=64512 Len=0 TSval=2321802434 TSecr=684596750
   27   0.311243   172.29.0.2 → 172.29.0.1   SMB2 158 Close Request File: srvsvc
   28   0.311297   172.29.0.1 → 172.29.0.2   SMB2 194 Close Response
   29   0.311571   172.29.0.2 → 172.29.0.1   SMB2 138 Tree Disconnect Request
   30   0.311654   172.29.0.1 → 172.29.0.2   SMB2 138 Tree Disconnect Response
   31   0.311693   172.29.0.2 → 172.29.0.1   TCP 66 56764 → 445 [FIN, ACK] Seq=1823 Ack=1827 Win=64512 Len=0 TSval=2321802435 TSecr=684596752
   32   0.311713   172.29.0.1 → 172.29.0.2   TCP 66 445 → 56764 [FIN, ACK] Seq=1827 Ack=1824 Win=65536 Len=0 TSval=684596752 TSecr=2321802435
   33   0.311725   172.29.0.2 → 172.29.0.1   TCP 66 56764 → 445 [ACK] Seq=1824 Ack=1828 Win=64512 Len=0 TSval=2321802435 TSecr=684596752
   34   0.336000   172.29.0.2 → 172.29.0.1   TCP 74 56778 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321802459 TSecr=0 WS=1024
   35   0.336016   172.29.0.1 → 172.29.0.2   TCP 74 445 → 56778 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684596776 TSecr=2321802459 WS=1024
   36   0.336026   172.29.0.2 → 172.29.0.1   TCP 66 56778 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321802459 TSecr=684596776
   37   0.336180   172.29.0.2 → 172.29.0.1   SMB2 318 Negotiate Protocol Request
   38   0.336184   172.29.0.1 → 172.29.0.2   TCP 66 445 → 56778 [ACK] Seq=1 Ack=253 Win=65536 Len=0 TSval=684596776 TSecr=2321802459
   39   0.337688   172.29.0.1 → 172.29.0.2   SMB2 354 Negotiate Protocol Response
   40   0.337737   172.29.0.2 → 172.29.0.1   TCP 66 56778 → 445 [ACK] Seq=253 Ack=289 Win=64512 Len=0 TSval=2321802461 TSecr=684596778
… 219 more
```

</details>

## Mechanism: Ordinary SMB file and RPC use against a Samba server (benign for every SMB rule of G3)

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

real smbclient, rpcclient and net rpc against Samba: share listing, file get/put, srvsvc/lsarpc/samr queries, svcctl service listing.

### In this trace

_`mechanism.md` has no `## benign-smb2.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "ntlmssp.messagetype == 0x00000002", "min": 1, "claim": "NTLM challenge from Samba"},
  {"filter": "ntlmssp.ntlmserverchallenge == aa:aa:aa:aa:aa:aa:aa:aa", "max": 0, "claim": "random challenge"},
  {"filter": "smb2.cmd == 5", "min": 3, "claim": "file and pipe opens"},
  {"filter": "dcerpc.pkt_type == 0", "min": 3, "claim": "RPC requests over SMB"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 259 frames (1..20000)
- PASS 'ntlmssp.messagetype == 0x00000002' matches 5 frame(s), expected 1..∞ [claim: NTLM challenge from Samba]
- PASS 'ntlmssp.ntlmserverchallenge == aa:aa:aa:aa:aa:aa:aa:aa' matches 0 frame(s), expected 0..0 [claim: random challenge]
- PASS 'smb2.cmd == 5' matches 32 frame(s), expected 3..∞ [claim: file and pipe opens]
- PASS 'dcerpc.pkt_type == 0' matches 22 frame(s), expected 3..∞ [claim: RPC requests over SMB]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign-smb2"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign-smb2.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/benign-smb2.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real client and server
- **Server/client:** victim alpine:3.22 samba; generator alpine:3.22 samba-client + samba-common-tools
- **Command:** `cyberlab run <lab> benign-smb2`
- **Environment:** `MODE=benign-smb2`, `PCAP=benign-smb2`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign-smb2.pcap tcp port 445 or tcp port 139` (network of `service:victim`) |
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

Generator output (last 15 lines of [`benign-smb2.generator.log`](benign-smb2.generator.log)):

```text
netname: IPC$
	remark:	IPC Service (Samba 4.21.9)
	path:	C:\tmp
	password:	
Domain Name: LAB
Domain Sid: (NULL SID)
user:[alice] rid:[0x3e8]
Account Name: alice, Authority Name: 59416DC4B203
Spooler                 "Print Spooler"
NETLOGON                "Net Logon"
RemoteRegistry          "Remote Registry Service"
WINS                    "Windows Internet Name Service (WINS)"
shared
IPC$
done benign-smb2
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`smb-benign.samba`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign-smb2` with the copy as `<lab-dir>`. It regenerates `out/benign-smb2.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
