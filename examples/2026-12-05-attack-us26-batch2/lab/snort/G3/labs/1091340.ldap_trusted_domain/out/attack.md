# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:57:53Z; regenerate with: cyberlab doc <lab> attack.pcap -->

(mode attack) — searchRequests; trustedDomain filters.

| | |
|---|---|
| Mission | Active Directory trust discovery LDAP filters (dsquery-style) and ordinary LDAP lookups, cleartext |
| Standards | [T1482](https://attack.mitre.org/techniques/T1482/), [RFC 4511](https://www.rfc-editor.org/rfc/rfc4511) |
| Lab | `1091340.ldap_trusted_domain` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:57:52Z |
| Frames | 39 (ether, pcap) |
| Duration | 0.006972 seconds (first packet 2026-12-05 20:57:47.999806 UTC) |
| Size | 3714 bytes |
| SHA-256 | `aae0c0646de39d73c18beff621532e1057394f6dee3b5c72ace14138f2206061` |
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
  n0 -- "24 frames" --> n1
  n1 -- "15 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.28.0.2` | `2e:e4:5a:e7:85:1e` | `generator` (built from `client-image/`) | 24 | 15 | Docker, while the lab ran |
| Victim | `172.28.0.1` | `56:a3:cf:6a:63:27` | `victim` (built from `server-image/`) | 15 | 24 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1482](https://attack.mitre.org/techniques/T1482/) | Domain Trust Discovery (attack.mitre.org, fetched 2026-12-05): dsquery * -filter "(objectClass=trustedDomain)" |
| Specification (RFC) | [RFC 4511](https://www.rfc-editor.org/rfc/rfc4511) | searchRequest BER |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** ldapsearch sends the dsquery filter "(objectClass=trustedDomain)" and two variants to a real OpenLDAP server; dsquery itself is Windows-only and binds with Kerberos sign and seal by default, so this is a cleartext stand-in client

## What it contains

- **Protocol:** LDAP on TCP 389 (cleartext simple bind)
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091340
- **Mission scope:** lab traces for Snort 3 rule(s) 1091340 (issue #91 batch 2, group G3)
- **Requested:** 2026-12-05: snort-G3 issue #91 batch 2 → attack.pcap, benign.pcap

### Exchange

18 of 39 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.28.0.2
  participant p1 as Victim<br/>172.28.0.1
  p0->>p1: [1] 0.000 s TCP 54682 → 389 [SYN]
  p0->>p1: [4] 0.000 s LDAP bindRequest(1) #quot;#lt;ROOT#gt;#quot; simple
  p1-->>p0: [6] 0.001 s LDAP bindResponse(1) success
  p0->>p1: [8] 0.001 s LDAP searchRequest(2) #quot;dc=lab,dc=local#quot; wholeSubtree
  p1-->>p0: [9] 0.002 s LDAP searchResDone(2) success  [0 results]
  p0->>p1: [10] 0.002 s LDAP unbindRequest(3)
  p0->>p1: [14] 0.004 s TCP 54692 → 389 [SYN]
  p0->>p1: [17] 0.004 s LDAP bindRequest(1) #quot;#lt;ROOT#gt;#quot; simple
  p1-->>p0: [19] 0.004 s LDAP bindResponse(1) success
  p0->>p1: [21] 0.004 s LDAP searchRequest(2) #quot;dc=lab,dc=local#quot; wholeSubtree
  p1-->>p0: [22] 0.004 s LDAP searchResDone(2) success  [0 results]
  p0->>p1: [23] 0.004 s LDAP unbindRequest(3)
  p0->>p1: [27] 0.006 s TCP 54706 → 389 [SYN]
  p0->>p1: [30] 0.007 s LDAP bindRequest(1) #quot;#lt;ROOT#gt;#quot; simple
  p1-->>p0: [32] 0.007 s LDAP bindResponse(1) success
  p0->>p1: [34] 0.007 s LDAP searchRequest(2) #quot;dc=lab,dc=local#quot; wholeSubtree
  p1-->>p0: [35] 0.007 s LDAP searchResDone(2) success  [0 results]
  p0->>p1: [36] 0.007 s LDAP unbindRequest(3)
  Note over p0,p1: 21 more frame(s) not drawn, 21 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006"]
  y-axis "frames"
  bar [6, 7, 0, 13, 0, 0, 13]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 24
  "LDAP" : 15
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:39 bytes:3066
  ip                                     frames:39 bytes:3066
    tcp                                  frames:39 bytes:3066
      ldap                               frames:15 bytes:1434
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                15 1098 bytes      24 1968 bytes      39 3066 bytes     0.000000000         0.0070
```

Packets (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   TCP 74 54682 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707445483 TSecr=0 WS=1024
    2   0.000016   172.28.0.1 → 172.28.0.2   TCP 74 389 → 54682 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291595147 TSecr=707445483 WS=1024
    3   0.000030   172.28.0.2 → 172.28.0.1   TCP 66 54682 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707445483 TSecr=4291595147
    4   0.000056   172.28.0.2 → 172.28.0.1   LDAP 80 bindRequest(1) "<ROOT>" simple 
    5   0.000059   172.28.0.1 → 172.28.0.2   TCP 66 389 → 54682 [ACK] Seq=1 Ack=15 Win=65536 Len=0 TSval=4291595147 TSecr=707445483
    6   0.000959   172.28.0.1 → 172.28.0.2   LDAP 80 bindResponse(1) success 
    7   0.001002   172.28.0.2 → 172.28.0.1   TCP 66 54682 → 389 [ACK] Seq=15 Ack=15 Win=64512 Len=0 TSval=707445484 TSecr=4291595148
    8   0.001085   172.28.0.2 → 172.28.0.1   LDAP 140 searchRequest(2) "dc=lab,dc=local" wholeSubtree 
    9   0.001500   172.28.0.1 → 172.28.0.2   LDAP 80 searchResDone(2) success  [0 results]
   10   0.001616   172.28.0.2 → 172.28.0.1   LDAP 73 unbindRequest(3) 
   11   0.001657   172.28.0.2 → 172.28.0.1   TCP 66 54682 → 389 [FIN, ACK] Seq=96 Ack=29 Win=64512 Len=0 TSval=707445484 TSecr=4291595148
   12   0.001763   172.28.0.1 → 172.28.0.2   TCP 66 389 → 54682 [FIN, ACK] Seq=29 Ack=97 Win=65536 Len=0 TSval=4291595149 TSecr=707445484
   13   0.001796   172.28.0.2 → 172.28.0.1   TCP 66 54682 → 389 [ACK] Seq=97 Ack=30 Win=64512 Len=0 TSval=707445485 TSecr=4291595149
   14   0.003569   172.28.0.2 → 172.28.0.1   TCP 74 54692 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707445486 TSecr=0 WS=1024
   15   0.003586   172.28.0.1 → 172.28.0.2   TCP 74 389 → 54692 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291595150 TSecr=707445486 WS=1024
   16   0.003596   172.28.0.2 → 172.28.0.1   TCP 66 54692 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707445486 TSecr=4291595150
   17   0.003620   172.28.0.2 → 172.28.0.1   LDAP 80 bindRequest(1) "<ROOT>" simple 
   18   0.003622   172.28.0.1 → 172.28.0.2   TCP 66 389 → 54692 [ACK] Seq=1 Ack=15 Win=65536 Len=0 TSval=4291595150 TSecr=707445486
   19   0.003696   172.28.0.1 → 172.28.0.2   LDAP 80 bindResponse(1) success 
   20   0.003714   172.28.0.2 → 172.28.0.1   TCP 66 54692 → 389 [ACK] Seq=15 Ack=15 Win=64512 Len=0 TSval=707445486 TSecr=4291595150
   21   0.003776   172.28.0.2 → 172.28.0.1   LDAP 185 searchRequest(2) "dc=lab,dc=local" wholeSubtree 
   22   0.003881   172.28.0.1 → 172.28.0.2   LDAP 80 searchResDone(2) success  [0 results]
   23   0.003918   172.28.0.2 → 172.28.0.1   LDAP 73 unbindRequest(3) 
   24   0.003930   172.28.0.2 → 172.28.0.1   TCP 66 54692 → 389 [FIN, ACK] Seq=141 Ack=29 Win=64512 Len=0 TSval=707445487 TSecr=4291595151
   25   0.003969   172.28.0.1 → 172.28.0.2   TCP 66 389 → 54692 [FIN, ACK] Seq=29 Ack=142 Win=65536 Len=0 TSval=4291595151 TSecr=707445487
   26   0.003981   172.28.0.2 → 172.28.0.1   TCP 66 54692 → 389 [ACK] Seq=142 Ack=30 Win=64512 Len=0 TSval=707445487 TSecr=4291595151
   27   0.006473   172.28.0.2 → 172.28.0.1   TCP 74 54706 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707445489 TSecr=0 WS=1024
   28   0.006494   172.28.0.1 → 172.28.0.2   TCP 74 389 → 54706 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291595153 TSecr=707445489 WS=1024
   29   0.006508   172.28.0.2 → 172.28.0.1   TCP 66 54706 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707445489 TSecr=4291595153
   30   0.006539   172.28.0.2 → 172.28.0.1   LDAP 80 bindRequest(1) "<ROOT>" simple 
   31   0.006545   172.28.0.1 → 172.28.0.2   TCP 66 389 → 54706 [ACK] Seq=1 Ack=15 Win=65536 Len=0 TSval=4291595153 TSecr=707445489
   32   0.006644   172.28.0.1 → 172.28.0.2   LDAP 80 bindResponse(1) success 
   33   0.006656   172.28.0.2 → 172.28.0.1   TCP 66 54706 → 389 [ACK] Seq=15 Ack=15 Win=64512 Len=0 TSval=707445489 TSecr=4291595153
   34   0.006743   172.28.0.2 → 172.28.0.1   LDAP 170 searchRequest(2) "dc=lab,dc=local" wholeSubtree 
   35   0.006855   172.28.0.1 → 172.28.0.2   LDAP 80 searchResDone(2) success  [0 results]
   36   0.006921   172.28.0.2 → 172.28.0.1   LDAP 73 unbindRequest(3) 
   37   0.006944   172.28.0.2 → 172.28.0.1   TCP 66 54706 → 389 [FIN, ACK] Seq=126 Ack=29 Win=64512 Len=0 TSval=707445490 TSecr=4291595154
   38   0.006961   172.28.0.1 → 172.28.0.2   TCP 66 389 → 54706 [FIN, ACK] Seq=29 Ack=127 Win=65536 Len=0 TSval=4291595154 TSecr=707445490
   39   0.006972   172.28.0.2 → 172.28.0.1   TCP 66 54706 → 389 [ACK] Seq=127 Ack=30 Win=64512 Len=0 TSval=707445490 TSecr=4291595154
```

</details>

## Mechanism: Active Directory trust discovery LDAP filters (dsquery-style) and ordinary LDAP lookups, cleartext

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

ldapsearch sends the dsquery filter "(objectClass=trustedDomain)" and two variants to a real OpenLDAP server; dsquery itself is Windows-only and binds with Kerberos sign and seal by default, so this is a cleartext stand-in client.

### In this trace

_`mechanism.md` has no `## attack.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "ldap.protocolOp == 3", "min": 3, "claim": "searchRequests"},
  {"filter": "frame contains \"trustedDomain\"", "min": 3, "claim": "trustedDomain filters"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 39 frames (1..20000)
- PASS 'ldap.protocolOp == 3' matches 3 frame(s), expected 3..∞ [claim: searchRequests]
- PASS 'frame contains "trustedDomain"' matches 3 frame(s), expected 3..∞ [claim: trustedDomain filters]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real client and server
- **Server/client:** victim alpine:3.22 openldap (slapd, mdb); generator alpine:3.22 openldap-clients
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 389` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `sh /lab/run.sh` |
| victim | built from `server-image/Dockerfile` | `sh /srv/start.sh` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-g3-1091340-ldap-generator:latest` | `sha256:3995fdc5361e` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-g3-1091340-ldap-victim:latest` | `sha256:cd0f99bedeb6` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `alpine:3.22` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `b0567eab8521d380…` | same |
| [`client-image/Dockerfile`](../client-image/Dockerfile) | `65d026f4be8f46ef…` | same |
| [`gen/run.sh`](../gen/run.sh) | `96421dd918dd811c…` | same |
| [`server-image/Dockerfile`](../server-image/Dockerfile) | `6ff0a200aa953211…` | same |
| [`server-image/base.ldif`](../server-image/base.ldif) | `98d6bb60a4195bc5…` | same |
| [`server-image/slapd.conf`](../server-image/slapd.conf) | `61620e83bf3abfa2…` | same |
| [`server-image/start.sh`](../server-image/start.sh) | `406312d946295a2a…` | same |

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
# numResponses: 1
# extended LDIF
#
# LDAPv3
# base <dc=lab,dc=local> with scope subtree
# filter: (&(objectClass=trustedDomain)(trustAttributes=*))
# requesting: trustPartner 
#

# search result
search: 2
result: 0 Success

# numResponses: 1
done attack
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091340.ldap_trusted_domain`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
