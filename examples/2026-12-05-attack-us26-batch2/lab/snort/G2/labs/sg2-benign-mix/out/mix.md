# mix.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:05:50Z; regenerate with: cyberlab doc <lab> mix.pcap -->

Browsing with 404s, 30+ DNS lookups (EDNS and not), SSH session on 22, FTP upload/download, pings; every G2 rule stays silent.

| | |
|---|---|
| Mission | Shared benign office-traffic trace for every snort-G2 rule (false-positive evidence) |
| Standards | none: benign traffic, not an attack |
| Lab | `sg2-benign-mix` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:05:48Z |
| Frames | 401 (ether, pcap) |
| Duration | 24.940957 seconds (first packet 2026-12-05 21:05:17.257660 UTC) |
| Size | 57845 bytes |
| SHA-256 | `e5f9b61eb2c0d59000c03c089725f2011de9909db87371061f7614e6eea5e5bd` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.27.0.2`** (lab service `generator`, `snortg2/kali-tools:20261205`) talks to **Server `172.27.0.1`** (lab service `victim`, `snortg2/kali-tools:20261205`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 1 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.27.0.2<br/>service generator<br/>snortg2/kali-tools:20261205"]
    n1["Server<br/>172.27.0.1<br/>service victim<br/>snortg2/kali-tools:20261205"]
    n2["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
  end
  n0 -- "217 frames" --> n1
  n1 -- "178 frames" --> n0
  n0 -- "4 frames" --> n2
  n1 -- "2 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `1a:ad:d1:b8:2d:29` | `generator` (`snortg2/kali-tools:20261205`) | 221 | 178 | Docker, while the lab ran |
| Server | `172.27.0.1` | `e6:74:4a:d6:fa:f0` | `victim` (`snortg2/kali-tools:20261205`) | 180 | 217 | Docker, while the lab ran |
| Other (broadcast) | `ff:ff:ff:ff:ff:ff` | — | — | 0 | 6 | the address itself |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: benign traffic, not an attack.

**Method followed:** none (benign protocol use with stock clients) → curl, dig, ssh, ping against nginx, dnsmasq, sshd, pyftpdlib

## What it contains

- **Protocol:** HTTP 80/8000, DNS UDP 53, SSH 22, FTP 21, ICMP
- **Made for:** snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- **Mission scope:** benign mixed traffic (web, DNS, SSH, FTP, ICMP) between one workstation and one office server; used as extra --benign for all G2 rules
- **Requested:** 2026-12-05: snort-G2 batch-2 writer request → mix.pcap

### Exchange

30 of 401 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  p1-->>p2: [1] 0.000 s ARP ARP Announcement for 172.27.0.1
  p0->>p2: [2] 0.782 s ARP ARP Announcement for 172.27.0.2
  p1-->>p2: [3] 1.000 s ARP ARP Announcement for 172.27.0.1
  p0->>p2: [4] 1.784 s ARP ARP Announcement for 172.27.0.2
  p0->>p2: [5] 2.785 s ARP ARP Announcement for 172.27.0.2
  p0->>p2: [6] 6.978 s ARP Who has 172.27.0.1? Tell 172.27.0.2
  p1-->>p0: [7] 6.978 s ARP 172.27.0.1 is at e6:74:4a:d6:fa:f0
  p0->>p1: [8] 6.978 s TCP 51426 → 80 [SYN]
  p0->>p1: [11] 6.978 s HTTP GET / HTTP/1.1
  p1-->>p0: [13] 6.984 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [15] 6.984 s HTTP GET /css/site.css HTTP/1.1
  p1-->>p0: [16] 6.984 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [17] 6.985 s HTTP GET /js/app.js HTTP/1.1
  p1-->>p0: [18] 6.986 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [19] 6.986 s HTTP GET /images/logo.png HTTP/1.1
  p1-->>p0: [20] 6.986 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [21] 6.986 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [22] 6.986 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [26] 6.996 s TCP 51442 → 80 [SYN]
  p0->>p1: [29] 6.996 s HTTP GET /about.html HTTP/1.1
  p1-->>p0: [31] 6.996 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [36] 7.370 s TCP 51446 → 80 [SYN]
  p0->>p1: [39] 7.370 s HTTP GET /contact.html HTTP/1.1
  p1-->>p0: [41] 7.375 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [46] 7.739 s TCP 51450 → 80 [SYN]
  p0->>p1: [49] 7.739 s HTTP GET /products/ HTTP/1.1
  p1-->>p0: [51] 7.741 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [56] 8.053 s TCP 51464 → 80 [SYN]
  p0->>p1: [59] 8.053 s HTTP GET /products/item1.html HTTP/1.1
  p1-->>p0: [61] 8.055 s HTTP HTTP/1.1 404 Not Found  (text/html)
  Note over p0,p1: 371 more frame(s) not drawn, 182 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24"]
  y-axis "frames"
  bar [2, 2, 1, 0, 0, 0, 30, 20, 35, 5, 48, 30, 10, 12, 12, 12, 4, 10, 10, 8, 10, 10, 8, 118, 4]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 209
  "DNS" : 62
  "HTTP" : 54
  "FTP" : 34
  "SSHv2" : 24
  "ICMP" : 8
  "ARP" : 7
  "other" : 3
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:401 bytes:51405
  arp                                    frames:7 bytes:294
  ip                                     frames:394 bytes:51111
    tcp                                  frames:324 bytes:43742
      http                               frames:54 bytes:14508
        data-text-lines                  frames:27 bytes:8531
          tcp.segments                   frames:3 bytes:207
      ssh                                frames:25 bytes:11304
      ftp                                frames:34 bytes:3027
        ftp.current-working-directory    frames:34 bytes:3027
      ftp-data                           frames:2 bytes:170
        ftp-data.setup-frame             frames:2 bytes:170
          ftp-data.setup-method          frames:2 bytes:170
            ftp-data.command             frames:2 bytes:170
    udp                                  frames:62 bytes:6585
      dns                                frames:62 bytes:6585
    icmp                                 frames:8 bytes:784
(deeper layers omitted)
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1               177 27 kB         217 23 kB         394 51 kB         6.978367000        17.9626
```

Packets (first 40 of 401) (`tshark -n -r mix.pcap`):

```text
    1   0.000000 e6:74:4a:d6:fa:f0 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.1
    2   0.782429 1a:ad:d1:b8:2d:29 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.2
    3   1.000375 e6:74:4a:d6:fa:f0 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.1
    4   1.784121 1a:ad:d1:b8:2d:29 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.2
    5   2.785037 1a:ad:d1:b8:2d:29 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.2
    6   6.978332 1a:ad:d1:b8:2d:29 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.1? Tell 172.27.0.2
    7   6.978361 e6:74:4a:d6:fa:f0 → 1a:ad:d1:b8:2d:29 ARP 42 172.27.0.1 is at e6:74:4a:d6:fa:f0
    8   6.978367   172.27.0.2 → 172.27.0.1   TCP 74 51426 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3201032663 TSecr=0 WS=1024
    9   6.978385   172.27.0.1 → 172.27.0.2   TCP 74 80 → 51426 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273381675 TSecr=3201032663 WS=1024
   10   6.978399   172.27.0.2 → 172.27.0.1   TCP 66 51426 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3201032663 TSecr=1273381675
   11   6.978434   172.27.0.2 → 172.27.0.1   HTTP 233 GET / HTTP/1.1 
   12   6.978438   172.27.0.1 → 172.27.0.2   TCP 66 80 → 51426 [ACK] Seq=1 Ack=168 Win=65536 Len=0 TSval=1273381675 TSecr=3201032663
   13   6.983750   172.27.0.1 → 172.27.0.2   HTTP 327 HTTP/1.1 200 OK  (text/html)
   14   6.983829   172.27.0.2 → 172.27.0.1   TCP 66 51426 → 80 [ACK] Seq=168 Ack=262 Win=64512 Len=0 TSval=3201032668 TSecr=1273381680
   15   6.984092   172.27.0.2 → 172.27.0.1   HTTP 245 GET /css/site.css HTTP/1.1 
   16   6.984376   172.27.0.1 → 172.27.0.2   HTTP 299 HTTP/1.1 200 OK  (text/css)
   17   6.984940   172.27.0.2 → 172.27.0.1   HTTP 242 GET /js/app.js HTTP/1.1 
   18   6.985795   172.27.0.1 → 172.27.0.2   HTTP 360 HTTP/1.1 404 Not Found  (text/html)
   19   6.985958   172.27.0.2 → 172.27.0.1   HTTP 248 GET /images/logo.png HTTP/1.1 
   20   6.986071   172.27.0.1 → 172.27.0.2   HTTP 360 HTTP/1.1 404 Not Found  (text/html)
   21   6.986191   172.27.0.2 → 172.27.0.1   HTTP 244 GET /favicon.ico HTTP/1.1 
   22   6.986350   172.27.0.1 → 172.27.0.2   HTTP 360 HTTP/1.1 404 Not Found  (text/html)
   23   6.986396   172.27.0.2 → 172.27.0.1   TCP 66 51426 → 80 [FIN, ACK] Seq=883 Ack=1377 Win=64512 Len=0 TSval=3201032671 TSecr=1273381683
   24   6.986503   172.27.0.1 → 172.27.0.2   TCP 66 80 → 51426 [FIN, ACK] Seq=1377 Ack=884 Win=65536 Len=0 TSval=1273381683 TSecr=3201032671
   25   6.986540   172.27.0.2 → 172.27.0.1   TCP 66 51426 → 80 [ACK] Seq=884 Ack=1378 Win=64512 Len=0 TSval=3201032671 TSecr=1273381683
   26   6.995745   172.27.0.2 → 172.27.0.1   TCP 74 51442 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3201032680 TSecr=0 WS=1024
   27   6.995784   172.27.0.1 → 172.27.0.2   TCP 74 80 → 51442 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273381692 TSecr=3201032680 WS=1024
   28   6.995808   172.27.0.2 → 172.27.0.1   TCP 66 51442 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3201032680 TSecr=1273381692
   29   6.996022   172.27.0.2 → 172.27.0.1   HTTP 219 GET /about.html HTTP/1.1 
   30   6.996036   172.27.0.1 → 172.27.0.2   TCP 66 80 → 51442 [ACK] Seq=1 Ack=154 Win=65536 Len=0 TSval=1273381693 TSecr=3201032681
   31   6.996298   172.27.0.1 → 172.27.0.2   HTTP 327 HTTP/1.1 200 OK  (text/html)
   32   6.996329   172.27.0.2 → 172.27.0.1   TCP 66 51442 → 80 [ACK] Seq=154 Ack=262 Win=64512 Len=0 TSval=3201032681 TSecr=1273381693
   33   6.996433   172.27.0.2 → 172.27.0.1   TCP 66 51442 → 80 [FIN, ACK] Seq=154 Ack=262 Win=64512 Len=0 TSval=3201032681 TSecr=1273381693
   34   6.996470   172.27.0.1 → 172.27.0.2   TCP 66 80 → 51442 [FIN, ACK] Seq=262 Ack=155 Win=65536 Len=0 TSval=1273381693 TSecr=3201032681
   35   6.996496   172.27.0.2 → 172.27.0.1   TCP 66 51442 → 80 [ACK] Seq=155 Ack=263 Win=64512 Len=0 TSval=3201032681 TSecr=1273381693
   36   7.370399   172.27.0.2 → 172.27.0.1   TCP 74 51446 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3201033055 TSecr=0 WS=1024
   37   7.370419   172.27.0.1 → 172.27.0.2   TCP 74 80 → 51446 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273382067 TSecr=3201033055 WS=1024
   38   7.370431   172.27.0.2 → 172.27.0.1   TCP 66 51446 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3201033055 TSecr=1273382067
   39   7.370465   172.27.0.2 → 172.27.0.1   HTTP 221 GET /contact.html HTTP/1.1 
   40   7.370468   172.27.0.1 → 172.27.0.2   TCP 66 80 → 51446 [ACK] Seq=1 Ack=156 Win=65536 Len=0 TSval=1273382067 TSecr=3201033055
… 361 more
```

</details>

## Mechanism: benign office mix

**Who is who:** `generator` = workstation (curl, dig, ssh, ping), `victim` = office server (nginx :80, python http.server :8000, sshd :22, dnsmasq :53, pyftpdlib :21). Addresses: see `out/mix.md`.

```mermaid
sequenceDiagram
  participant W as workstation
  participant S as office server
  W->>S: HTTP page views (:80, :8000)
  W->>S: DNS lookups
  W->>S: SSH session (:22)
  W->>S: FTP upload/download
  W->>S: ping
```

Not an attack: this trace is the false-positive check shared by all snort-G2 rules.

### In this trace

```mermaid
sequenceDiagram
  participant W as workstation
  participant S as server
  W->>S: web, DNS, SSH, FTP, ICMP in about a minute
  S-->>W: normal answers
```

### References

- [RFC 1035 DNS](https://www.rfc-editor.org/rfc/rfc1035), [RFC 959 FTP](https://www.rfc-editor.org/rfc/rfc959), [RFC 4253 SSH](https://www.rfc-editor.org/rfc/rfc4253)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 20, "claim": "web browsing incl. 404s and the :8000 app"},
  {"filter": "dns.flags.response == 0", "min": 25, "claim": "ordinary DNS lookups"},
  {"filter": "tcp.dstport == 22 && tcp.payload[0:4] == 53:53:48:2d", "min": 1, "claim": "SSH on 22"},
  {"filter": "ftp.request.command == \"STOR\"", "min": 1, "claim": "FTP upload"},
  {"filter": "icmp.type == 8", "min": 4, "claim": "Linux pings"},
  {"filter": "ip", "min": 200, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 401 frames (1..20000)
- PASS 'http.request' matches 27 frame(s), expected 20..∞ [claim: web browsing incl. 404s and the :8000 app]
- PASS 'dns.flags.response == 0' matches 31 frame(s), expected 25..∞ [claim: ordinary DNS lookups]
- PASS 'tcp.dstport == 22 && tcp.payload[0:4] == 53:53:48:2d' matches 1 frame(s), expected 1..∞ [claim: SSH on 22]
- PASS 'ftp.request.command == "STOR"' matches 1 frame(s), expected 1..∞ [claim: FTP upload]
- PASS 'icmp.type == 8' matches 4 frame(s), expected 4..∞ [claim: Linux pings]
- PASS 'ip' matches 394 frame(s), expected 200..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode mix"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/mix.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 8 checks, PASS"]
  s6["out/mix.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real clients and servers give real stacks and timing
- **Server/client:** snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- **Command:** `cyberlab run <lab> mix`
- **Environment:** `MODE=mix`, `PCAP=mix`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/mix.pcap ip or arp` (network of `service:victim`) |
| generator | `snortg2/kali-tools:20261205` | `bash /lab/gen.sh victim mix` |
| victim | `snortg2/kali-tools:20261205` | `bash /lab/victim.sh mix` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `snortg2/kali-tools:20261205` | `sha256:1b3a473103e2` | — | linux/arm64 |
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `73c3e7c62a66b152…` | same |
| [`gen.sh`](../gen.sh) | `16d398ae67b7a322…` | same |
| [`victim.sh`](../victim.sh) | `7de02408cc55109a…` | same |

Generator output (last 15 lines of [`mix.generator.log`](mix.generator.log)):

```text
shm              64M   24K   64M   1% /dev/shm
/dev/nvme0n1p2  3.7T  1.8T  1.8T  50% /lab/victim.sh
tmpfs            60G     0   60G   0% /proc/acpi
tmpfs            60G     0   60G   0% /proc/asound
tmpfs            60G     0   60G   0% /proc/scsi
tmpfs            60G     0   60G   0% /sys/firmware
PING 172.27.0.1 (172.27.0.1) 56(84) bytes of data.
64 bytes from 172.27.0.1: icmp_seq=1 ttl=64 time=0.032 ms
64 bytes from 172.27.0.1: icmp_seq=2 ttl=64 time=0.034 ms
64 bytes from 172.27.0.1: icmp_seq=3 ttl=64 time=0.039 ms
64 bytes from 172.27.0.1: icmp_seq=4 ttl=64 time=0.063 ms

--- 172.27.0.1 ping statistics ---
4 packets transmitted, 4 received, 0% packet loss, time 1511ms
rtt min/avg/max/mdev = 0.032/0.042/0.063/0.012 ms
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`sg2-benign-mix`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> mix` with the copy as `<lab-dir>`. It regenerates `out/mix.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
