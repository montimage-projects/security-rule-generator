# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:58:05Z; regenerate with: cyberlab doc <lab> benign.pcap -->

(mode benign) — ordinary searches; no trust discovery.

| | |
|---|---|
| Mission | Active Directory trust discovery LDAP filters (dsquery-style) and ordinary LDAP lookups, cleartext |
| Standards | [T1482](https://attack.mitre.org/techniques/T1482/), [RFC 4511](https://www.rfc-editor.org/rfc/rfc4511) |
| Lab | `1091340.ldap_trusted_domain` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:58:04Z |
| Frames | 86 (ether, pcap) |
| Duration | 0.013253 seconds (first packet 2026-12-05 20:58:00.596194 UTC) |
| Size | 8187 bytes |
| SHA-256 | `5d12ea4446b01c4070c227e75e0bdc95b556de8fc3a934795b5abcbc1a31943c` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.27.0.2`** (lab service `generator`, built from `client-image/`) talks to **Server `172.27.0.1`** (lab service `victim`, built from `server-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.27.0.2<br/>service generator<br/>built from client-image/"]
    n1["Server<br/>172.27.0.1<br/>service victim<br/>built from server-image/"]
  end
  n0 -- "52 frames" --> n1
  n1 -- "34 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `d2:b8:66:82:73:c3` | `generator` (built from `client-image/`) | 52 | 34 | Docker, while the lab ran |
| Server | `172.27.0.1` | `da:04:59:06:cc:bb` | `victim` (built from `server-image/`) | 34 | 52 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 86 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 34952 → 389 [SYN]
  p0->>p1: [4] 0.000 s LDAP bindRequest(1) #quot;#lt;ROOT#gt;#quot; simple
  p1-->>p0: [6] 0.000 s LDAP bindResponse(1) success
  p0->>p1: [8] 0.000 s LDAP searchRequest(2) #quot;dc=lab,dc=local#quot; wholeSubtree
  p1-->>p0: [9] 0.001 s LDAP searchResDone(2) success  [0 results]
  p0->>p1: [10] 0.001 s LDAP unbindRequest(3)
  p0->>p1: [14] 0.003 s TCP 34954 → 389 [SYN]
  p0->>p1: [17] 0.003 s LDAP bindRequest(1) #quot;#lt;ROOT#gt;#quot; simple
  p1-->>p0: [19] 0.003 s LDAP bindResponse(1) success
  p0->>p1: [21] 0.003 s LDAP searchRequest(2) #quot;dc=lab,dc=local#quot; wholeSubtree
  p1-->>p0: [22] 0.003 s LDAP searchResDone(2) success  [0 results]
  p0->>p1: [23] 0.003 s LDAP unbindRequest(3)
  p0->>p1: [27] 0.006 s TCP 34970 → 389 [SYN]
  p0->>p1: [30] 0.006 s LDAP bindRequest(1) #quot;#lt;ROOT#gt;#quot; simple
  p1-->>p0: [32] 0.006 s LDAP bindResponse(1) success
  p0->>p1: [34] 0.006 s LDAP searchRequest(2) #quot;dc=lab,dc=local#quot; wholeSubtree
  p1-->>p0: [35] 0.006 s LDAP searchResEntry(2) #quot;uid=alice,ou=people,dc=lab,dc=lo…
  p1-->>p0: [36] 0.006 s LDAP searchResDone(2) success  [1 result]
  p0->>p1: [38] 0.006 s LDAP unbindRequest(3)
  p0->>p1: [42] 0.008 s TCP 34974 → 389 [SYN]
  p0->>p1: [45] 0.008 s LDAP bindRequest(1) #quot;#lt;ROOT#gt;#quot; simple
  p1-->>p0: [47] 0.008 s LDAP bindResponse(1) success
  p0->>p1: [49] 0.008 s LDAP searchRequest(2) #quot;ou=people,dc=lab,dc=local#quot; wholeS…
  p1-->>p0: [50] 0.008 s LDAP searchResEntry(2) #quot;uid=alice,ou=people,dc=lab,dc=lo…
  p1-->>p0: [51] 0.008 s LDAP searchResDone(2) success  [1 result]
  p0->>p1: [53] 0.008 s LDAP unbindRequest(3)
  p0->>p1: [57] 0.010 s TCP 34978 → 389 [SYN]
  p0->>p1: [60] 0.010 s LDAP bindRequest(1) #quot;#lt;ROOT#gt;#quot; simple
  p1-->>p0: [62] 0.010 s LDAP bindResponse(1) success
  p0->>p1: [64] 0.010 s LDAP searchRequest(2) #quot;dc=lab,dc=local#quot; wholeSubtree
  Note over p0,p1: 56 more frame(s) not drawn, 46 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009", "0.01", "0.011", "0.012", "0.013"]
  y-axis "frames"
  bar [13, 0, 8, 5, 0, 8, 7, 8, 7, 5, 10, 0, 8, 7]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 52
  "LDAP" : 34
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:86 bytes:6787
  ip                                     frames:86 bytes:6787
    tcp                                  frames:86 bytes:6787
      ldap                               frames:34 bytes:3259
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                34 2743 bytes      52 4044 bytes      86 6787 bytes     0.000000000         0.0133
```

Packets (first 40 of 86) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 34952 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200589023 TSecr=0 WS=1024
    2   0.000020   172.27.0.1 → 172.27.0.2   TCP 74 389 → 34952 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272938035 TSecr=3200589023 WS=1024
    3   0.000031   172.27.0.2 → 172.27.0.1   TCP 66 34952 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200589023 TSecr=1272938035
    4   0.000055   172.27.0.2 → 172.27.0.1   LDAP 80 bindRequest(1) "<ROOT>" simple 
    5   0.000057   172.27.0.1 → 172.27.0.2   TCP 66 389 → 34952 [ACK] Seq=1 Ack=15 Win=65536 Len=0 TSval=1272938035 TSecr=3200589023
    6   0.000316   172.27.0.1 → 172.27.0.2   LDAP 80 bindResponse(1) success 
    7   0.000351   172.27.0.2 → 172.27.0.1   TCP 66 34952 → 389 [ACK] Seq=15 Ack=15 Win=64512 Len=0 TSval=3200589024 TSecr=1272938035
    8   0.000435   172.27.0.2 → 172.27.0.1   LDAP 130 searchRequest(2) "dc=lab,dc=local" wholeSubtree 
    9   0.000706   172.27.0.1 → 172.27.0.2   LDAP 80 searchResDone(2) success  [0 results]
   10   0.000777   172.27.0.2 → 172.27.0.1   LDAP 73 unbindRequest(3) 
   11   0.000787   172.27.0.2 → 172.27.0.1   TCP 66 34952 → 389 [FIN, ACK] Seq=86 Ack=29 Win=64512 Len=0 TSval=3200589024 TSecr=1272938036
   12   0.000821   172.27.0.1 → 172.27.0.2   TCP 66 389 → 34952 [FIN, ACK] Seq=29 Ack=87 Win=65536 Len=0 TSval=1272938036 TSecr=3200589024
   13   0.000837   172.27.0.2 → 172.27.0.1   TCP 66 34952 → 389 [ACK] Seq=87 Ack=30 Win=64512 Len=0 TSval=3200589024 TSecr=1272938036
   14   0.002626   172.27.0.2 → 172.27.0.1   TCP 74 34954 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200589026 TSecr=0 WS=1024
   15   0.002652   172.27.0.1 → 172.27.0.2   TCP 74 389 → 34954 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272938038 TSecr=3200589026 WS=1024
   16   0.002671   172.27.0.2 → 172.27.0.1   TCP 66 34954 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200589026 TSecr=1272938038
   17   0.002717   172.27.0.2 → 172.27.0.1   LDAP 80 bindRequest(1) "<ROOT>" simple 
   18   0.002727   172.27.0.1 → 172.27.0.2   TCP 66 389 → 34954 [ACK] Seq=1 Ack=15 Win=65536 Len=0 TSval=1272938038 TSecr=3200589026
   19   0.002826   172.27.0.1 → 172.27.0.2   LDAP 80 bindResponse(1) success 
   20   0.002837   172.27.0.2 → 172.27.0.1   TCP 66 34954 → 389 [ACK] Seq=15 Ack=15 Win=64512 Len=0 TSval=3200589026 TSecr=1272938038
   21   0.002895   172.27.0.2 → 172.27.0.1   LDAP 165 searchRequest(2) "dc=lab,dc=local" wholeSubtree 
   22   0.003059   172.27.0.1 → 172.27.0.2   LDAP 80 searchResDone(2) success  [0 results]
   23   0.003170   172.27.0.2 → 172.27.0.1   LDAP 73 unbindRequest(3) 
   24   0.003200   172.27.0.2 → 172.27.0.1   TCP 66 34954 → 389 [FIN, ACK] Seq=121 Ack=29 Win=64512 Len=0 TSval=3200589026 TSecr=1272938038
   25   0.003227   172.27.0.1 → 172.27.0.2   TCP 66 389 → 34954 [FIN, ACK] Seq=29 Ack=122 Win=65536 Len=0 TSval=1272938038 TSecr=3200589026
   26   0.003237   172.27.0.2 → 172.27.0.1   TCP 66 34954 → 389 [ACK] Seq=122 Ack=30 Win=64512 Len=0 TSval=3200589026 TSecr=1272938038
   27   0.005659   172.27.0.2 → 172.27.0.1   TCP 74 34970 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200589029 TSecr=0 WS=1024
   28   0.005681   172.27.0.1 → 172.27.0.2   TCP 74 389 → 34970 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272938041 TSecr=3200589029 WS=1024
   29   0.005699   172.27.0.2 → 172.27.0.1   TCP 66 34970 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200589029 TSecr=1272938041
   30   0.005728   172.27.0.2 → 172.27.0.1   LDAP 80 bindRequest(1) "<ROOT>" simple 
   31   0.005735   172.27.0.1 → 172.27.0.2   TCP 66 389 → 34970 [ACK] Seq=1 Ack=15 Win=65536 Len=0 TSval=1272938041 TSecr=3200589029
   32   0.005785   172.27.0.1 → 172.27.0.2   LDAP 80 bindResponse(1) success 
   33   0.005798   172.27.0.2 → 172.27.0.1   TCP 66 34970 → 389 [ACK] Seq=15 Ack=15 Win=64512 Len=0 TSval=3200589029 TSecr=1272938041
   34   0.005859   172.27.0.2 → 172.27.0.1   LDAP 141 searchRequest(2) "dc=lab,dc=local" wholeSubtree 
   35   0.006018   172.27.0.1 → 172.27.0.2   LDAP 127 searchResEntry(2) "uid=alice,ou=people,dc=lab,dc=local" 
   36   0.006058   172.27.0.1 → 172.27.0.2   LDAP 80 searchResDone(2) success  [1 result]
   37   0.006099   172.27.0.2 → 172.27.0.1   TCP 66 34970 → 389 [ACK] Seq=90 Ack=90 Win=64512 Len=0 TSval=3200589029 TSecr=1272938041
   38   0.006126   172.27.0.2 → 172.27.0.1   LDAP 73 unbindRequest(3) 
   39   0.006135   172.27.0.2 → 172.27.0.1   TCP 66 34970 → 389 [FIN, ACK] Seq=97 Ack=90 Win=64512 Len=0 TSval=3200589029 TSecr=1272938041
   40   0.006203   172.27.0.1 → 172.27.0.2   TCP 66 389 → 34970 [FIN, ACK] Seq=90 Ack=98 Win=65536 Len=0 TSval=1272938041 TSecr=3200589029
… 46 more
```

</details>

## Mechanism: Active Directory trust discovery LDAP filters (dsquery-style) and ordinary LDAP lookups, cleartext

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

ldapsearch sends the dsquery filter "(objectClass=trustedDomain)" and two variants to a real OpenLDAP server; dsquery itself is Windows-only and binds with Kerberos sign and seal by default, so this is a cleartext stand-in client.

### In this trace

_`mechanism.md` has no `## benign.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "ldap.protocolOp == 3", "min": 5, "claim": "ordinary searches"},
  {"filter": "frame contains \"trustedDomain\"", "max": 0, "claim": "no trust discovery"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 86 frames (1..20000)
- PASS 'ldap.protocolOp == 3' matches 6 frame(s), expected 5..∞ [claim: ordinary searches]
- PASS 'frame contains "trustedDomain"' matches 0 frame(s), expected 0..0 [claim: no trust discovery]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real client and server
- **Server/client:** victim alpine:3.22 openldap (slapd, mdb); generator alpine:3.22 openldap-clients
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 389` (network of `service:victim`) |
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

Generator output (last 15 lines of [`benign.generator.log`](benign.generator.log)):

```text
# filter: (objectClass=*)
# requesting: namingContexts 
#

#
dn:
namingContexts: dc=lab,dc=local

# search result
search: 2
result: 0 Success

# numResponses: 2
# numEntries: 1
done benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091340.ldap_trusted_domain`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
