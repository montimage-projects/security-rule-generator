# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:59:03Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Login, LIST, RETR, SITE CHMOD, HELP, HELP SITE; all three rules stay silent.

| | |
|---|---|
| Mission | command markers of the Metasploit FTP remote-code-execution modules (vsftpd 2.3.4 backdoor, ProFTPD 1.3.3c backdoor, ProFTPD mod_copy) against a real FTP server, and a normal FTP session |
| Standards | [T1210](https://attack.mitre.org/techniques/T1210/), [CVE-2011-2523](https://nvd.nist.gov/vuln/detail/CVE-2011-2523), [CVE-2015-3306](https://nvd.nist.gov/vuln/detail/CVE-2015-3306) |
| Lab | `t1210-ftp` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:55:56Z |
| Frames | 54 (ether, pcap) |
| Duration | 0.031726 seconds (first packet 2026-12-05 20:55:52.172185 UTC) |
| Size | 5716 bytes |
| SHA-256 | `d2803feffbff23ed316bde314a7ae3697a68ee909efdd5c16450d13754e0e51b` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.28.0.2`** (lab service `generator`, `python:3.12-slim`) talks to **Server `172.28.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.28.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Server<br/>172.28.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n1 -- "30 frames" --> n0
  n0 -- "24 frames" --> n1
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.28.0.2` | `72:2d:2a:b2:c7:a9` | `generator` (`python:3.12-slim`) | 24 | 30 | Docker, while the lab ran |
| Server | `172.28.0.1` | `aa:1c:c8:7a:e8:23` | `victim` (built from `victim-image/`) | 30 | 24 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services (attack.mitre.org) |
| Vulnerability (CVE) | [CVE-2011-2523](https://nvd.nist.gov/vuln/detail/CVE-2011-2523) | (vsftpd 2.3.4 backdoor, cve.org) |
| Vulnerability (CVE) | [CVE-2015-3306](https://nvd.nist.gov/vuln/detail/CVE-2015-3306) | (ProFTPD mod_copy, cve.org) |
| Other | — | ProFTPD 1.3.3c backdoor — no CVE (Metasploit module references) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** rapid7/metasploit-framework modules/exploits/unix/ftp/vsftpd_234_backdoor.rb, proftpd_133c_backdoor.rb, proftpd_modcopy_exec.rb → a stdlib ftplib client sends each module's trigger command (inert PHP marker instead of the module's web shell); the server is a current, patched ProFTPD, so nothing is exploited

## What it contains

- **Protocol:** FTP over TCP 21
- **Made for:** suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh for rules 1092330-1092332
- **Mission scope:** FTP control-channel triggers of Metasploit's unix/ftp RCE exploits, for Suricata rules 1092330, 1092331, 1092332
- **Requested:** 2026-12-05: suricata-G3 request → attack-vsftpd.pcap, attack-proftpd.pcap, attack-modcopy.pcap, benign.pcap

### Exchange

30 of 54 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.28.0.2
  participant p1 as Server<br/>172.28.0.1
  p0->>p1: [1] 0.000 s TCP 40352 → 21 [SYN]
  p1-->>p0: [4] 0.001 s FTP Response: 220 ProFTPD Server (lab ftp) [172.28.0.1]
  p0->>p1: [6] 0.001 s FTP Request: USER testuser
  p1-->>p0: [8] 0.001 s FTP Response: 331 Password required for testuser
  p0->>p1: [9] 0.001 s FTP Request: PASS testpass
  p1-->>p0: [10] 0.030 s FTP Response: 230 User testuser logged in
  p0->>p1: [11] 0.030 s FTP Request: PWD
  p1-->>p0: [12] 0.030 s FTP Response: 257 #quot;/#quot; is the current directory
  p0->>p1: [13] 0.030 s FTP Request: TYPE A
  p1-->>p0: [14] 0.030 s FTP Response: 200 Type set to A
  p0->>p1: [15] 0.030 s FTP Request: PASV
  p1-->>p0: [16] 0.030 s FTP Response: 227 Entering Passive Mode (172,28,0,1,117,…
  p0->>p1: [17] 0.031 s FTP Request: LIST
  p1-->>p0: [18] 0.031 s FTP Response: 150 Opening ASCII mode data connection for…
  p1-->>p0: [19] 0.031 s FTP Response: 226 Transfer complete
  p0->>p1: [21] 0.031 s FTP Request: TYPE I
  p1-->>p0: [22] 0.031 s FTP Response: 200 Type set to I
  p0->>p1: [23] 0.031 s FTP Request: PASV
  p1-->>p0: [24] 0.031 s FTP Response: 227 Entering Passive Mode (172,28,0,1,117,…
  p0->>p1: [25] 0.031 s FTP Request: RETR readme.txt
  p1-->>p0: [26] 0.031 s FTP Response: 150 Opening BINARY mode data connection fo…
  p1-->>p0: [27] 0.031 s FTP Response: 226 Transfer complete
  p0->>p1: [29] 0.031 s FTP Request: SITE CHMOD 644 readme.txt
  p1-->>p0: [30] 0.031 s FTP Response: 550 CHMOD 644 readme.txt: Operation not pe…
  p0->>p1: [31] 0.031 s FTP Request: HELP
  p1-->>p0: [32] 0.031 s FTP Response: 214-The following commands are recognized …
  p1-->>p0: [33] 0.031 s FTP Response:  CWD     XCWD    CDUP    XCUP    SMNT*   Q…
  p1-->>p0: [34] 0.031 s FTP Response:  EPRT    EPSV    ALLO    RNFR    RNTO    D…
  p1-->>p0: [36] 0.031 s FTP Response:  XRMD    MKD     XMKD    PWD     XPWD    S…
  p1-->>p0: [38] 0.031 s FTP Response:  NOOP    FEAT    OPTS    HOST    CLNT    A…
  Note over p0,p1: 24 more frame(s) not drawn, 14 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.002 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.002", "0.004", "0.006", "0.008", "0.01", "0.012", "0.014", "0.016", "0.018", "0.02", "0.022", "0.024", "0.026", "0.028", "0.03"]
  y-axis "frames"
  bar [9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 38]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "FTP" : 39
  "TCP" : 15
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:54 bytes:4828
  ip                                     frames:54 bytes:4828
    tcp                                  frames:54 bytes:4828
      ftp                                frames:39 bytes:3822
        ftp.current-working-directory    frames:39 bytes:3822
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                30 3100 bytes      24 1728 bytes      54 4828 bytes     0.000000000         0.0317
```

Packets (first 40 of 54) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   TCP 74 40352 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707329655 TSecr=0 WS=1024
    2   0.000018   172.28.0.1 → 172.28.0.2   TCP 74 21 → 40352 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291479319 TSecr=707329655 WS=1024
    3   0.000028   172.28.0.2 → 172.28.0.1   TCP 66 40352 → 21 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707329655 TSecr=4291479319
    4   0.001043   172.28.0.1 → 172.28.0.2   FTP 109 Response: 220 ProFTPD Server (lab ftp) [172.28.0.1]
    5   0.001078   172.28.0.2 → 172.28.0.1   TCP 66 40352 → 21 [ACK] Seq=1 Ack=44 Win=64512 Len=0 TSval=707329656 TSecr=4291479320
    6   0.001136   172.28.0.2 → 172.28.0.1   FTP 81 Request: USER testuser
    7   0.001143   172.28.0.1 → 172.28.0.2   TCP 66 21 → 40352 [ACK] Seq=44 Ack=16 Win=65536 Len=0 TSval=4291479320 TSecr=707329656
    8   0.001252   172.28.0.1 → 172.28.0.2   FTP 102 Response: 331 Password required for testuser
    9   0.001311   172.28.0.2 → 172.28.0.1   FTP 81 Request: PASS testpass
   10   0.029666   172.28.0.1 → 172.28.0.2   FTP 95 Response: 230 User testuser logged in
   11   0.029763   172.28.0.2 → 172.28.0.1   FTP 71 Request: PWD
   12   0.029802   172.28.0.1 → 172.28.0.2   FTP 100 Response: 257 "/" is the current directory
   13   0.029824   172.28.0.2 → 172.28.0.1   FTP 74 Request: TYPE A
   14   0.029842   172.28.0.1 → 172.28.0.2   FTP 85 Response: 200 Type set to A
   15   0.029857   172.28.0.2 → 172.28.0.1   FTP 72 Request: PASV
   16   0.029916   172.28.0.1 → 172.28.0.2   FTP 114 Response: 227 Entering Passive Mode (172,28,0,1,117,53).
   17   0.030605   172.28.0.2 → 172.28.0.1   FTP 72 Request: LIST
   18   0.030674   172.28.0.1 → 172.28.0.2   FTP 120 Response: 150 Opening ASCII mode data connection for file list
   19   0.030829   172.28.0.1 → 172.28.0.2   FTP 89 Response: 226 Transfer complete
   20   0.030837   172.28.0.2 → 172.28.0.1   TCP 66 40352 → 21 [ACK] Seq=56 Ack=287 Win=64512 Len=0 TSval=707329686 TSecr=4291479350
   21   0.030849   172.28.0.2 → 172.28.0.1   FTP 74 Request: TYPE I
   22   0.030866   172.28.0.1 → 172.28.0.2   FTP 85 Response: 200 Type set to I
   23   0.030877   172.28.0.2 → 172.28.0.1   FTP 72 Request: PASV
   24   0.030910   172.28.0.1 → 172.28.0.2   FTP 114 Response: 227 Entering Passive Mode (172,28,0,1,117,50).
   25   0.030955   172.28.0.2 → 172.28.0.1   FTP 83 Request: RETR readme.txt
   26   0.031006   172.28.0.1 → 172.28.0.2   FTP 132 Response: 150 Opening BINARY mode data connection for readme.txt (6 bytes)
   27   0.031219   172.28.0.1 → 172.28.0.2   FTP 89 Response: 226 Transfer complete
   28   0.031227   172.28.0.2 → 172.28.0.1   TCP 66 40352 → 21 [ACK] Seq=87 Ack=443 Win=64512 Len=0 TSval=707329686 TSecr=4291479350
   29   0.031233   172.28.0.2 → 172.28.0.1   FTP 93 Request: SITE CHMOD 644 readme.txt
   30   0.031280   172.28.0.1 → 172.28.0.2   FTP 117 Response: 550 CHMOD 644 readme.txt: Operation not permitted
   31   0.031296   172.28.0.2 → 172.28.0.1   FTP 72 Request: HELP
   32   0.031328   172.28.0.1 → 172.28.0.2   FTP 133 Response: 214-The following commands are recognized (* =>'s unimplemented):
   33   0.031333   172.28.0.1 → 172.28.0.2   FTP 133 Response:  CWD     XCWD    CDUP    XCUP    SMNT*   QUIT    PORT    PASV    
   34   0.031337   172.28.0.1 → 172.28.0.2   FTP 133 Response:  EPRT    EPSV    ALLO    RNFR    RNTO    DELE    MDTM    RMD     
   35   0.031338   172.28.0.2 → 172.28.0.1   TCP 66 40352 → 21 [ACK] Seq=120 Ack=628 Win=64512 Len=0 TSval=707329686 TSecr=4291479350
   36   0.031343   172.28.0.1 → 172.28.0.2   FTP 133 Response:  XRMD    MKD     XMKD    PWD     XPWD    SIZE    SYST    HELP    
   37   0.031353   172.28.0.2 → 172.28.0.1   TCP 66 40352 → 21 [ACK] Seq=120 Ack=762 Win=64512 Len=0 TSval=707329687 TSecr=4291479350
   38   0.031354   172.28.0.1 → 172.28.0.2   FTP 133 Response:  NOOP    FEAT    OPTS    HOST    CLNT    AUTH*   CCC*    CONF*   
   39   0.031359   172.28.0.1 → 172.28.0.2   FTP 133 Response:  ENC*    MIC*    PBSZ*   PROT*   TYPE    STRU    MODE    RETR    
   40   0.031363   172.28.0.1 → 172.28.0.2   FTP 133 Response:  STOR    STOU    APPE    REST    ABOR    RANG    USER    PASS
… 14 more
```

</details>

## Mechanism: Metasploit FTP RCE triggers (vsftpd 2.3.4 backdoor CVE-2011-2523, ProFTPD 1.3.3c backdoor, ProFTPD mod_copy CVE-2015-3306)

**Who is who:** the attacker is the lab's `generator` service, a stdlib ftplib client sending the modules' trigger commands; the victim is the `victim` service, a patched ProFTPD. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as generator (Metasploit-style client)
  participant V as victim (ProFTPD)
  V-->>A: 220 banner
  A->>V: USER <rand>:)   (vsftpd 2.3.4 backdoor would open a shell on 6200)
  A->>V: HELP ACIDBITCHEZ (ProFTPD 1.3.3c backdoor would spawn a root shell)
  A->>V: SITE CPFR /proc/self/cmdline, SITE CPTO /tmp/.<?php ...?> (mod_copy writes a PHP file)
  V-->>A: replies (patched server: nothing happens)
```

Each module triggers its vulnerability with one recognisable control-channel command: a user name ending in ":)" (vsftpd 2.3.4 backdoor), the literal "HELP ACIDBITCHEZ" (ProFTPD 1.3.3c tarball backdoor), and unauthenticated SITE CPFR/CPTO copying /proc/self/cmdline into a file named after PHP code (mod_copy). A detector keys on those command lines; normal clients never send them. The lab sends the commands to a real but patched server; the PHP text is an inert marker.

### In this trace

```mermaid
sequenceDiagram
  participant C as generator
  participant V as victim
  C->>V: USER/PASS (230), PWD, LIST, RETR, SITE CHMOD, HELP, HELP SITE, QUIT
```

All three rules stay silent. Lab capture.

### References

- [vsftpd_234_backdoor.rb](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/unix/ftp/vsftpd_234_backdoor.rb) — USER ending in ":)"
- [proftpd_133c_backdoor.rb](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/unix/ftp/proftpd_133c_backdoor.rb) — HELP ACIDBITCHEZ
- [proftpd_modcopy_exec.rb](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/unix/ftp/proftpd_modcopy_exec.rb) — SITE CPFR/CPTO
- [CVE-2011-2523](https://www.cve.org/CVERecord?id=CVE-2011-2523) — vsftpd 2.3.4 backdoor
- [CVE-2015-3306](https://www.cve.org/CVERecord?id=CVE-2015-3306) — ProFTPD mod_copy
- [T1210](https://attack.mitre.org/techniques/T1210/) — Exploitation of Remote Services

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "ftp.response.code == 230", "min": 1, "claim": "one successful login"},
  {"filter": "ftp.request.command == \"SITE\"", "min": 1, "claim": "look-alike: a normal SITE command"},
  {"filter": "ftp.request.command == \"HELP\"", "min": 1, "claim": "look-alike: a normal HELP command"},
  {"filter": "ftp.request.arg contains \":)\" || ftp.request.arg contains \"ACIDBITCHEZ\" || ftp.request.arg contains \"CPFR\" || ftp.request.arg contains \"CPTO\"", "max": 0, "claim": "none of the attack markers"},
  {"filter": "ftp", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 54 frames (1..10000)
- PASS 'ftp.response.code == 230' matches 1 frame(s), expected 1..∞ [claim: one successful login]
- PASS 'ftp.request.command == "SITE"' matches 1 frame(s), expected 1..∞ [claim: look-alike: a normal SITE command]
- PASS 'ftp.request.command == "HELP"' matches 2 frame(s), expected 1..∞ [claim: look-alike: a normal HELP command]
- PASS 'ftp.request.arg contains ":)" || ftp.request.arg contains "ACIDBITCHEZ" || ftp.request.arg contains "CPFR" || ftp.request.arg contains "CPTO"' matches 0 frame(s), expected 0..0 [claim: none of the attack markers]
- PASS 'ftp' matches 39 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — a real FTP server answers each command
- **Server/client:** ProFTPD (debian:12-slim proftpd-core, cyberlab ftp-bruteforce victim image); python:3.12-slim ftplib client
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 21` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/attack.py victim benign` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-t1210-ftp-victim:latest` | `sha256:3cd8965e6ba1` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `python:3.12-slim` | `sha256:ff710677e697` | `python@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159` | linux/arm64/v8 |
| base `debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`attack.py`](../attack.py) | `53b985352a29c917…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `f958d26444d81c0e…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `61fde4b692a9538a…` | same |
| [`victim-image/proftpd.conf`](../victim-image/proftpd.conf) | `27a46edfff37b65a…` | same |

Generator output (last 15 lines of [`benign.generator.log`](benign.generator.log)):

```text
PWD -> 257 "/" is the current directory
-rw-r--r--   1 0        0               6 Nov 17 23:23 readme.txt
SITE CHMOD 644 readme.txt -> 550 CHMOD 644 readme.txt: Operation not permitted
HELP -> 214-The following commands are recognized (* =>'s unimplemented):
 CWD     XCWD    CDUP    XCUP    SMNT*   QUIT    PORT    PASV    
 EPRT    EPSV    ALLO    RNFR    RNTO    DELE    MDTM    RMD     
 XRMD    MKD     XMKD    PWD     XPWD    SIZE    SYST    HELP    
 NOOP    FEAT    OPTS    HOST    CLNT    AUTH*   CCC*    CONF*   
 ENC*    MIC*    PBSZ*   PROT*   TYPE    STRU    MODE    RETR    
 STOR    STOU    APPE    REST    ABOR    RANG    USER    PASS    
 ACCT*   REIN*   LIST    NLST    STAT    SITE    MLSD    MLST    
214 Direct comments to root@172.28.0.1
HELP SITE -> 214-HELP
 CHGRP
214 CHMOD
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1210-ftp`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
