# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:58:59Z; regenerate with: cyberlab doc <lab> benign.pcap -->

User, domain and group searches; rule 1092390 stays silent.

| | |
|---|---|
| Mission | Active Directory trusted-domain discovery with dsquery (LDAP search filter objectClass=trustedDomain), and normal LDAP directory searches |
| Standards | [T1482](https://attack.mitre.org/techniques/T1482/) |
| Lab | `t1482-trustdisc` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T20:58:58Z |
| Frames | 24 (ether, pcap) |
| Duration | 0.023000 seconds (first packet 2024-12-05 12:00:00.000000 UTC) |
| Size | 2282 bytes |
| SHA-256 | `e11f4c8e9ed1ef27f5d63ba0e0be9af357903cca6ee10ac91f200a7011fbb059` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `10.0.0.15`** talks to **Server `10.0.0.10`**. The trace is derived from `attack.pcap` (a crafted trace): `gen.py` edited or added frames, so its addresses are that trace's unless the script wrote them.

```mermaid
flowchart LR
  subgraph net["derived from attack.pcap by gen.py: addresses from there"]
    n0["Client<br/>10.0.0.15"]
    n1["Server<br/>10.0.0.10"]
  end
  n0 -- "13 frames" --> n1
  n1 -- "11 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `10.0.0.15` | `02:00:00:00:00:0f` | — | 13 | 11 | `Roles:` line in mechanism.md |
| Server | `10.0.0.10` | `02:00:01:00:00:0a` | — | 11 | 13 | `Roles:` line in mechanism.md |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1482](https://attack.mitre.org/techniques/T1482/) | Domain Trust Discovery (attack.mitre.org) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** T1482 names dsquery * -filter "(objectClass=trustedDomain)"; the trustedDomain class (Microsoft AD schema) → gen.py writes an LDAPv3 simple bind, searchRequest with equalityMatch objectClass=trustedDomain and objectCategory=trustedDomain, a result entry and done

## What it contains

- **Protocol:** LDAP over TCP 389 (cleartext, no SASL sealing)
- **Made for:** suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh --attack/--benign for rules 1092390
- **Mission scope:** LDAP searches for trustedDomain objects, for Suricata rule 1092390
- **Requested:** 2026-12-05: suricata-G3 request → attack.pcap, benign.pcap

### Exchange

10 of 24 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>10.0.0.15
  participant p1 as Server<br/>10.0.0.10
  p0->>p1: [1] 0.000 s TCP 50160 → 389 [SYN]
  p0->>p1: [4] 0.003 s LDAP bindRequest(1) #quot;CN=alice,CN=Users,DC=lab,DC=local#quot; s…
  p1-->>p0: [6] 0.005 s LDAP bindResponse(1) success
  p0->>p1: [8] 0.007 s LDAP searchRequest(2) #quot;DC=lab,DC=local#quot; wholeSubtree
  p1-->>p0: [10] 0.009 s LDAP searchResEntry(2) #quot;CN=alice,CN=Users,DC=lab,DC=loca…
  p1-->>p0: [12] 0.011 s LDAP searchResDone(2) success  [1 result]
  p0->>p1: [14] 0.013 s LDAP searchRequest(3) #quot;DC=lab,DC=local#quot; wholeSubtree
  p1-->>p0: [16] 0.015 s LDAP searchResDone(3) success  [1 result]
  p0->>p1: [18] 0.017 s LDAP searchRequest(4) #quot;CN=Users,DC=lab,DC=local#quot; wholeSu…
  p1-->>p0: [20] 0.019 s LDAP searchResDone(4) success  [1 result]
  Note over p0,p1: 14 more frame(s) not drawn, 14 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009", "0.01", "0.011", "0.012", "0.013", "0.014", "0.015", "0.016", "0.017", "0.018", "0.019", "0.02", "0.021", "0.022"]
  y-axis "frames"
  bar [1, 1, 1, 1, 1, 1, 1, 1, 2, 0, 2, 0, 2, 0, 2, 0, 1, 2, 1, 0, 1, 2, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 15
  "LDAP" : 9
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:24 bytes:1874
  ip                                     frames:24 bytes:1874
    tcp                                  frames:24 bytes:1874
      ldap                               frames:9 bytes:974
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.0.0.15            <-> 10.0.0.10                 11 772 bytes      13 1102 bytes      24 1874 bytes     0.000000000         0.0230
```

Packets (`tshark -n -r benign.pcap`):

```text
    1   0.000000    10.0.0.15 → 10.0.0.10    TCP 60 50160 → 389 [SYN] Seq=0 Win=65535 Len=0
    2   0.001000    10.0.0.10 → 10.0.0.15    TCP 60 389 → 50160 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0
    3   0.002000    10.0.0.15 → 10.0.0.10    TCP 60 50160 → 389 [ACK] Seq=1 Ack=1 Win=65535 Len=0
    4   0.003000    10.0.0.15 → 10.0.0.10    LDAP 121 bindRequest(1) "CN=alice,CN=Users,DC=lab,DC=local" simple 
    5   0.004000    10.0.0.10 → 10.0.0.15    TCP 60 389 → 50160 [ACK] Seq=1 Ack=68 Win=65535 Len=0
    6   0.005000    10.0.0.10 → 10.0.0.15    LDAP 68 bindResponse(1) success 
    7   0.006000    10.0.0.15 → 10.0.0.10    TCP 60 50160 → 389 [ACK] Seq=68 Ack=15 Win=65535 Len=0
    8   0.007000    10.0.0.15 → 10.0.0.10    LDAP 168 searchRequest(2) "DC=lab,DC=local" wholeSubtree 
    9   0.008000    10.0.0.10 → 10.0.0.15    TCP 60 389 → 50160 [ACK] Seq=15 Ack=182 Win=65535 Len=0
   10   0.009000    10.0.0.10 → 10.0.0.15    LDAP 140 searchResEntry(2) "CN=alice,CN=Users,DC=lab,DC=local" 
   11   0.010000    10.0.0.15 → 10.0.0.10    TCP 60 50160 → 389 [ACK] Seq=182 Ack=101 Win=65535 Len=0
   12   0.011000    10.0.0.10 → 10.0.0.15    LDAP 68 searchResDone(2) success  [1 result]
   13   0.012000    10.0.0.15 → 10.0.0.10    TCP 60 50160 → 389 [ACK] Seq=182 Ack=115 Win=65535 Len=0
   14   0.013000    10.0.0.15 → 10.0.0.10    LDAP 135 searchRequest(3) "DC=lab,DC=local" wholeSubtree 
   15   0.014000    10.0.0.10 → 10.0.0.15    TCP 60 389 → 50160 [ACK] Seq=115 Ack=263 Win=65535 Len=0
   16   0.015000    10.0.0.10 → 10.0.0.15    LDAP 68 searchResDone(3) success  [1 result]
   17   0.016000    10.0.0.15 → 10.0.0.10    TCP 60 50160 → 389 [ACK] Seq=263 Ack=129 Win=65535 Len=0
   18   0.017000    10.0.0.15 → 10.0.0.10    LDAP 138 searchRequest(4) "CN=Users,DC=lab,DC=local" wholeSubtree 
   19   0.018000    10.0.0.10 → 10.0.0.15    TCP 60 389 → 50160 [ACK] Seq=129 Ack=347 Win=65535 Len=0
   20   0.019000    10.0.0.10 → 10.0.0.15    LDAP 68 searchResDone(4) success  [1 result]
   21   0.020000    10.0.0.15 → 10.0.0.10    TCP 60 50160 → 389 [ACK] Seq=347 Ack=143 Win=65535 Len=0
   22   0.021000    10.0.0.15 → 10.0.0.10    TCP 60 50160 → 389 [FIN, ACK] Seq=347 Ack=143 Win=65535 Len=0
   23   0.022000    10.0.0.10 → 10.0.0.15    TCP 60 389 → 50160 [FIN, ACK] Seq=143 Ack=348 Win=65535 Len=0
   24   0.023000    10.0.0.15 → 10.0.0.10    TCP 60 50160 → 389 [ACK] Seq=348 Ack=144 Win=65535 Len=0
```

</details>

## Mechanism: dsquery trusted-domain discovery over LDAP

**Who is who:** the attacker is 10.0.0.15 running dsquery; the victim is 10.0.0.10, the domain controller. Crafted traces (synthetic, `gen.py`, standard library only): fixed addresses, named in each trace's Roles line.

```mermaid
sequenceDiagram
  participant A as 10.0.0.15 (dsquery)
  participant DC as 10.0.0.10 (DC, LDAP 389)
  A->>DC: bindRequest
  A->>DC: searchRequest filter (objectClass=trustedDomain)
  DC-->>A: searchResEntry CN=partner.local,CN=System,...
  DC-->>A: searchResDone
```

Trust relationships are stored in Active Directory as trustedDomain objects under CN=System. dsquery (and other LDAP tools) list them with a search whose filter names that class. In a cleartext LDAP search the filter is BER: an equalityMatch with the attribute objectClass or objectCategory and the value trustedDomain. Normal clients search users, groups and computers, not trust objects.

### In this trace

```mermaid
sequenceDiagram
  participant C as 10.0.0.15
  participant DC as 10.0.0.10
  C->>DC: bind, user, domain and group searches
```

Rule 1092390 stays silent. Synthetic (crafted).

### References

- [T1482](https://attack.mitre.org/techniques/T1482/) — Domain Trust Discovery (dsquery example)
- [trustedDomain class](https://learn.microsoft.com/en-us/windows/win32/adschema/c-trusteddomain)
- [ADSI binding with encryption](https://learn.microsoft.com/en-us/windows/win32/adsi/binding-with-encryption) — sealing only with ADS_USE_SEALING

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "ldap.protocolOp == 3", "min": 3, "claim": "user, domain and group searches"},
  {"filter": "frame contains \"trustedDomain\"", "max": 0},
  {"filter": "ldap", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 24 frames (1..10000)
- PASS 'ldap.protocolOp == 3' matches 3 frame(s), expected 3..∞ [claim: user, domain and group searches]
- PASS 'frame contains "trustedDomain"' matches 0 frame(s), expected 0..0
- PASS 'ldap' matches 9 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft benign.pcap"]
  s1["gen.py in the tools container, no network"]
  s2[("out/benign.pcap")]
  s3["verify against expect.json: 5 checks, PASS"]
  s4["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — no Active Directory domain controller in the lab; the rule keys on one BER-encoded filter in one message, which a crafted trace carries deterministically.
- **Command:** `cyberlab craft <lab> benign.pcap --script gen.py -- benign.pcap@t1482`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Traces in `out/` that the script names, as they were when it ran (it derives this trace from them):

- `attack.pcap` `ccf04fcf73e8d81df7dc35e71e25b16a2bc516c3430c06d8126b080013144b45`

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen.py`](../gen.py) | `663a41afc17e9b14…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1482-trustdisc`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> benign.pcap --script gen.py -- benign.pcap@t1482` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `e11f4c8e9ed1ef27f5d63ba0e0be9af357903cca6ee10ac91f200a7011fbb059`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace (see the list above). The expectations still decide whether the rerun shows what this trace shows.
