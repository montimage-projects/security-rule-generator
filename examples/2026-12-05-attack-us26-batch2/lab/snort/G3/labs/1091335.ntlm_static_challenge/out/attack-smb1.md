# attack-smb1.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:04:46Z; regenerate with: cyberlab doc <lab> attack-smb1.pcap -->

(mode attack-smb1) — impacket fixed server challenge; SMB1 session setup.

| | |
|---|---|
| Mission | Forced SMB authentication to an impacket smbserver.py capture server (fixed NTLM challenge) |
| Standards | [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `1091335.ntlm_static_challenge` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:04:45Z |
| Frames | 22 (ether, pcap) |
| Duration | 0.029421 seconds (first packet 2026-12-05 21:04:30.729564 UTC) |
| Size | 3961 bytes |
| SHA-256 | `7ab4d044146282b0194925e72556d98b8b77a1bedf6223c74c579f363eb2c81a` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.27.0.2`** (lab service `generator`, built from `client-image/`) attacks **Victim `172.27.0.1`** (lab service `victim`, built from `server-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.27.0.2<br/>service generator<br/>built from client-image/"]
    n1["Victim<br/>172.27.0.1<br/>service victim<br/>built from server-image/"]
  end
  n0 -- "12 frames" --> n1
  n1 -- "10 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.27.0.2` | `22:0e:ce:90:62:f0` | `generator` (built from `client-image/`) | 12 | 10 | Docker, while the lab ran |
| Victim | `172.27.0.1` | `ee:59:b0:f5:94:c8` | `victim` (built from `server-image/`) | 10 | 12 | Docker, while the lab ran |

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

15 of 22 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.27.0.2
  participant p1 as Victim<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 41812 → 445 [SYN]
  p0->>p1: [4] 0.001 s SMB Negotiate Protocol Request
  p1-->>p0: [6] 0.006 s SMB Negotiate Protocol Response
  p0->>p1: [8] 0.006 s SMB Session Setup AndX Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [9] 0.024 s SMB Session Setup AndX Response, NTLMSSP_CHALLENGE, Error…
  p0->>p1: [10] 0.025 s SMB Session Setup AndX Request, NTLMSSP_AUTH, User: LAB\…
  p1-->>p0: [11] 0.026 s SMB Session Setup AndX Response
  p0->>p1: [12] 0.026 s SMB Tree Connect AndX Request, Path: \\VICTIM\SHARE
  p1-->>p0: [13] 0.026 s SMB Tree Connect AndX Response
  p0->>p1: [14] 0.026 s SMB Trans2 Request, FIND_FIRST2, Pattern: \*
  p1-->>p0: [15] 0.028 s SMB Trans2 Response, FIND_FIRST2, Files: . .. readme.txt
  p0->>p1: [16] 0.028 s SMB Trans2 Request, QUERY_FS_INFO, Query Full FS Size In…
  p1-->>p0: [17] 0.029 s SMB Trans2 Response, QUERY_FS_INFO
  p0->>p1: [18] 0.029 s SMB Tree Disconnect Request
  p1-->>p0: [19] 0.029 s SMB Tree Disconnect Response
  Note over p0,p1: 7 more frame(s) not drawn, 7 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009", "0.01", "0.011", "0.012", "0.013", "0.014", "0.015", "0.016", "0.017", "0.018", "0.019", "0.02", "0.021", "0.022", "0.023", "0.024", "0.025", "0.026", "0.027", "0.028", "0.029"]
  y-axis "frames"
  bar [5, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 2, 0, 4, 4]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SMB" : 14
  "TCP" : 8
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:22 bytes:3585
  ip                                     frames:22 bytes:3585
    tcp                                  frames:22 bytes:3585
      nbss                               frames:14 bytes:3041
        smb                              frames:14 bytes:3041
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                10 1752 bytes      12 1833 bytes      22 3585 bytes     0.000000000         0.0294
```

Packets (`tshark -n -r attack-smb1.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 41812 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200979156 TSecr=0 WS=1024
    2   0.000019   172.27.0.1 → 172.27.0.2   TCP 74 445 → 41812 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273328169 TSecr=3200979156 WS=1024
    3   0.000046   172.27.0.2 → 172.27.0.1   TCP 66 41812 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200979157 TSecr=1273328169
    4   0.000948   172.27.0.2 → 172.27.0.1   SMB 132 Negotiate Protocol Request
    5   0.000955   172.27.0.1 → 172.27.0.2   TCP 66 445 → 41812 [ACK] Seq=1 Ack=67 Win=65536 Len=0 TSval=1273328169 TSecr=3200979157
    6   0.005606   172.27.0.1 → 172.27.0.2   SMB 185 Negotiate Protocol Response
    7   0.005645   172.27.0.2 → 172.27.0.1   TCP 66 41812 → 445 [ACK] Seq=67 Ack=120 Win=64512 Len=0 TSval=3200979162 TSecr=1273328174
    8   0.006311   172.27.0.2 → 172.27.0.1   SMB 226 Session Setup AndX Request, NTLMSSP_NEGOTIATE
    9   0.024218   172.27.0.1 → 172.27.0.2   SMB 348 Session Setup AndX Response, NTLMSSP_CHALLENGE, Error: STATUS_MORE_PROCESSING_REQUIRED
   10   0.024891   172.27.0.2 → 172.27.0.1   SMB 582 Session Setup AndX Request, NTLMSSP_AUTH, User: LAB\alice
   11   0.025763   172.27.0.1 → 172.27.0.2   SMB 158 Session Setup AndX Response
   12   0.025864   172.27.0.2 → 172.27.0.1   SMB 150 Tree Connect AndX Request, Path: \\VICTIM\SHARE
   13   0.026266   172.27.0.1 → 172.27.0.2   SMB 134 Tree Connect AndX Response
   14   0.026341   172.27.0.2 → 172.27.0.1   SMB 158 Trans2 Request, FIND_FIRST2, Pattern: \*
   15   0.028319   172.27.0.1 → 172.27.0.2   SMB 458 Trans2 Response, FIND_FIRST2, Files: . .. readme.txt
   16   0.028467   172.27.0.2 → 172.27.0.1   SMB 142 Trans2 Request, QUERY_FS_INFO, Query Full FS Size Info
   17   0.028947   172.27.0.1 → 172.27.0.2   SMB 158 Trans2 Response, QUERY_FS_INFO
   18   0.028996   172.27.0.2 → 172.27.0.1   SMB 105 Tree Disconnect Request
   19   0.029222   172.27.0.1 → 172.27.0.2   SMB 105 Tree Disconnect Response
   20   0.029252   172.27.0.2 → 172.27.0.1   TCP 66 41812 → 445 [FIN, ACK] Seq=1034 Ack=1085 Win=64512 Len=0 TSval=3200979186 TSecr=1273328198
   21   0.029385   172.27.0.1 → 172.27.0.2   TCP 66 445 → 41812 [FIN, ACK] Seq=1085 Ack=1035 Win=65536 Len=0 TSval=1273328198 TSecr=3200979186
   22   0.029421   172.27.0.2 → 172.27.0.1   TCP 66 41812 → 445 [ACK] Seq=1035 Ack=1086 Win=64512 Len=0 TSval=3200979186 TSecr=1273328198
```

</details>

## Mechanism: Forced SMB authentication to an impacket smbserver.py capture server (fixed NTLM challenge)

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

the victim side is a real Samba smbclient authenticating (lab placeholder credentials) to a real impacket smbserver.py, the server attackers run to capture NTLMSSP exchanges.

### In this trace

_`mechanism.md` has no `## attack-smb1.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "ntlmssp.ntlmserverchallenge == aa:aa:aa:aa:aa:aa:aa:aa", "min": 1, "claim": "impacket fixed server challenge"},
  {"filter": "smb.cmd == 0x73", "min": 2, "claim": "SMB1 session setup"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 22 frames (1..20000)
- PASS 'ntlmssp.ntlmserverchallenge == aa:aa:aa:aa:aa:aa:aa:aa' matches 1 frame(s), expected 1..∞ [claim: impacket fixed server challenge]
- PASS 'smb.cmd == 0x73' matches 4 frame(s), expected 2..∞ [claim: SMB1 session setup]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-smb1"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-smb1.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack-smb1.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real client and server
- **Server/client:** victim python:3.12-slim + impacket 0.12.0 smbserver.py -smb2support; generator alpine:3.22 samba-client
- **Command:** `cyberlab run <lab> attack-smb1`
- **Environment:** `MODE=attack-smb1`, `PCAP=attack-smb1`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-smb1.pcap tcp port 445` (network of `service:victim`) |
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

Generator output (last 6 lines of [`attack-smb1.generator.log`](attack-smb1.generator.log)):

```text
  .                                   D     4096  Sat Dec  5 21:04:22 2026
  ..                                  D     4096  Sat Dec  5 21:04:22 2026
  readme.txt                         AN        6  Sat Dec  5 21:04:22 2026

		148529400 blocks of size 7680. 148529400 blocks available
done attack-smb1
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091335.ntlm_static_challenge`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-smb1` with the copy as `<lab-dir>`. It regenerates `out/attack-smb1.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
