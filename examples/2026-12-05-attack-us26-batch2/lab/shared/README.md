# Linux-only evidence refresh — real protocol traffic for issue #91 batch 2

Batch-2 covered several Windows-protocol ATT&CK techniques whose IDS rules were tested only on
**crafted byte-level traces**. This refresh regenerates that evidence as **real protocol traffic**
produced by open-source Linux implementations inside isolated `cyberlab` labs, so the rules can be
re-tested on genuine packets (timing, framing and server refusals included).

- **Purpose:** defensive detection-rule testing. The lab realm, accounts and passwords are synthetic,
  throwaway values on an internal Docker network; no real system or credential is involved.
- **No weapons:** detection-string / wire-marker traffic only. No exploit code and no shellcode;
  EternalBlue (batch-2 rule 366 / T1210 SMB1) is out of scope. DCSync replicates only krbtgt metadata.
- **Isolation:** every lab runs on an internal, `inhibit_ipv4` Docker bridge with no egress; all base
  images are digest-pinned; built per cyberlab's lab contract (mission.json/expect.json/compose/
  provenance/verify). Every trace passed `cyberlab verify` and the `rule-test` capture-profile set
  (`checksum-bad`, `pcapng`) under `out/profiles/`.
- **Where built:** DGX (arm64, Ubuntu 24.04, Docker 29.2.1), cyberlab v1.8.0 @123cef8.
  Source traces live on the DGX at `~/experiments/attack-us26-b2/refresh/traces/<lab>/<mode>.pcap`
  (+ `.provenance.json`); the labs at `~/experiments/attack-us26-b2/refresh/labs/<lab>`.

## Versions and era choice

The US26 / NetworkEnterprise captures sit in the **2024-01 .. 2026-05** window. Tools are pinned to
that era:

| Component | Version | Why |
|---|---|---|
| impacket (client + rogue smbserver) | **0.12.0** (pip `impacket==0.12.0`, released 2024-05) | inside the US26 window; the generation era for these techniques |
| Samba AD DC / smbd / smbclient | **4.19.5** (Ubuntu 24.04 `samba` package) | current stable Linux AD implementation in the window |
| Base images | `ubuntu:24.04@sha256:168a88cc…` (DC), `debian:12-slim@sha256:734a72b3…` (clients/servers) | digest-pinned, multi-arch (arm64-native) |
| loic / benign-noise | cyberlab built-in templates (every image `@sha256` pinned) | clean-room Python reimplementations / benign library, used as-is |

## Labs

### samba-ad — real Samba AD DC (realm LAB.TEST) vs an impacket 0.12.0 domain client  (real tool)
One DC (`203.0.113.10`) provisioned fresh at container start; one client (`203.0.113.32`). Modes:

| mode | marker on the wire | re-tests |
|---|---|---|
| `dcsync` | DRSUAPI bind (e3514235-…) + **IDL_DRSGetNCChanges opnum 3** (sealed; opnum in the cleartext PDU header) | MMT 360, Snort 1091301, Suricata 1092360 (T1003.006) |
| `dcsync-nopriv` | DRSUAPI bind at RPC **PKT_INTEGRITY** (sign only) | same rules — see "could not be produced" |
| `psexec` | SVCCTL bind (367abb81-…) + **ROpenSCManagerW opnum 15** + **RCreateServiceW opnum 12** (MS-SCMR) + **PSEXESVC** (UTF-16LE) | MMT 368/369, Snort 1091310, Suricata 1092350 (T1569.002) |
| `qwinsta` | TSTS **LSM_API_service** pipe open (SMB2 CREATE) | MMT 361, Snort 1091305, Suricata 1092370 (T1033) |
| `trust-discovery` | **(objectClass=trustedDomain)** LDAP filter in a cleartext simple bind (+ GSSAPI sealed + GetADUsers for contrast) | MMT 367, Snort 1091340, Suricata 1092390 (T1482) |
| `share-removal` | SMB2 TREE_CONNECT then TREE_DISCONNECT (net use /delete equivalent) | general SMB; no dedicated batch-2 rule |
| `benign` | Kerberos logon, SMB file I/O, LDAP lookup; no DCSync/SVCCTL markers | false-positive evidence for all of the above |

Server behaviour is real: Samba answers DRSUAPI replication and LDAP, and **refuses** SVCCTL service
creation and TSTS enumeration (it is a DC, not a Windows host). Per the mission, the **client request**
is the detection marker; the server's refusal is recorded (see the per-trace `out/<mode>.md`).

### forced-auth — SMB/NTLM forced authentication (T1187)  (real tool)
smbclient (the coerced victim, `192.0.2.32`) NTLM-authenticates to a rogue SMB server (`192.0.2.10`).

| mode | marker | re-tests |
|---|---|---|
| `fixed-challenge` | NTLMSSP CHALLENGE serverChallenge = **1122334455667788** over SMB2 | MMT 362, Suricata 1092380 |
| `fixed-challenge-smb1` | same fixed challenge over **SMB1 (NT1)** | Snort 1091335, Suricata 1092381 |
| `random-challenge` | NTLM challenge present but **random** (contrast) | — |
| `benign` | normal SMB2 session to a real Samba file server (server's own random challenge) | false-positive evidence |

In these four modes both ends hold TEST-NET addresses, so neither side is RFC 1918: the Suricata
rules 1092380/1092381 (RFC 1918 source to a non-RFC 1918 destination) cannot fire on them, and the
old `benign` is not a meaningful negative for them. The `wan-*` modes (added 2026-12-06) use cyberlab's
fake-WAN addressing: the coerced client sends from an internal **RFC 1918** address (`10.20.0.32`) to
the capture server on the fake-WAN address `192.0.2.10`, so the session is **private -> outside**.

| mode | marker | re-tests |
|---|---|---|
| `wan-stock-challenge` | **stock** impacket 0.12.0 `smbserver.py -smb2support` (no challenge option): serverChallenge **0xAA x8** on the wire (`SimpleSMBServer` sets config `challenge = "A"*16`, read as hex; the example's "4141…" comment is wrong) | MMT 362, Snort 1091335 (AA branch), Suricata 1092380 |
| `wan-fixed-challenge` | fixed **1122334455667788** over SMB2, private -> outside | MMT 362, Snort 1091335, Suricata 1092380 |
| `wan-fixed-challenge-smb1` | fixed **1122334455667788** over SMB1 (NT1), private -> outside | MMT 362, Snort 1091335, Suricata 1092381 |
| `wan-random-challenge` | **random** challenge, private -> outside (the AUTHENTICATE still leaves the network) | Suricata 1092380 (by design); contrast for MMT 362 / Snort 1091335 |
| `wan-benign` | the same client to the internal Samba file server alias `10.20.0.20` (private -> private) | false-positive evidence for all four rules |

How the addresses are made: cyberlab's policy accepts only a TEST-NET `ipam` subnet, so the RFC 1918
addresses cannot be pinned in `docker-compose.yml`. The client and server add them at run time as /32
aliases with /32 on-link routes (`cap_add: [NET_ADMIN]`, iproute2) on the same isolated internal bridge;
provenance and the trace documents therefore still name the pinned `192.0.2.32` for the generator, while
the packets carry `10.20.0.32` (expect.json checks the direction and that no TCP uses `192.0.2.32`). This
works on a Docker host without `br_netfilter` (the DGX); a host whose bridge filters off-subnet frames
would drop the session.

### loic — LOIC TCP/UDP/HTTP flood  (reimplementation)
cyberlab's built-in `loic` template (clean-room Python reimplementation of LOIC's documented flood
wire behaviour; **not** the real Windows tool). Modes `tcp`, `udp`, `http`, `benign`; each attack
trace carries the "Low Orbit Ion Cannon" signature. Re-tests the T1498/T1499 flood rules.

### benign-noise — default benign set  (benign library)
cyberlab's built-in `benign-noise` library, run once, all 8 scenarios (`win-keepalive`,
`tls-retry-reset`, `browser-cdn-burst`, `dns`, `rdp`, `smb`, `internet-scan`,
`tls-retry-reset-nat`). This is the shared false-positive set the generator skills attach to every
attack rule; run alone (it needs ~12-15 containers). Replay a HOME_NET/EXTERNAL_NET rule with
`HOME_NET = 198.51.100.160/28`.

## What could not be produced, and why

- **Unsealed DsGetNCChanges (dcsync-nopriv):** Samba AD DC **requires RPC packet privacy** for DRSUAPI
  replication, so an unsealed (PKT_INTEGRITY) `DsGetNCChanges` is refused before transmission. The
  integrity-level DRSUAPI **bind** is captured; the unsealed opnum-3 stub is not produced against
  Samba (it would require a misconfigured/other DC). The sealed `dcsync` trace already carries opnum 3
  in the cleartext PDU header, which is what the rules key on.
- **impacket 0.12.0 vs Samba 4.19 DRSUAPI/LDAP reply parsing:** `secretsdump` and `GetADUsers` raise
  parse errors on Samba's replies ("Something went wrong with the DRSUAPI approach" / "list index out
  of range"); the **client requests are still on the wire** (the markers). For `dcsync`, opnum 3 is
  emitted by a direct same-connection `DsGetNCChanges` call because secretsdump aborts (on the reply)
  before reaching it.
- **SVCCTL create / TSTS enumeration succeed? No — Samba refuses** (ERROR_SERVICE_DOES_NOT_EXIST /
  STATUS_OBJECT_NAME_NOT_FOUND). Expected: Samba is a DC, not a Windows service/terminal host. The
  request bytes (CreateServiceW, LSM pipe open, PSEXESVC name) are the detection markers and are present.
- **Second replicating DC for benign DRSUAPI (the real DCSync look-alike):** not built — a second
  provisioned DC plus a domain join is heavy and slow for this refresh. Legitimate DC-to-DC
  replication is the one benign source that also calls `DsGetNCChanges`; deployments should allow-list
  known DC pairs (noted in the rules). The `benign` trace covers normal single-DC client activity.
- **EternalBlue / T1210 SMB1 exploit (rule 366):** out of scope (exploit code).
- **ntlmrelayx proper (forced-auth random):** ntlmrelayx needs relay targets; impacket's
  `SimpleSMBServer` with a per-start random challenge stands in for its SMB-server capture mode.

## Files

- `<lab>/` — the full cyberlab lab: `docker-compose.yml`, `expect.json`, `mission.md`, `mechanism.md`,
  the image build contexts, and `out/` (pcaps < 1 MB, `<mode>.provenance.json`, the per-trace
  `<mode>.md` document, generator/capture logs, `verify.json`, and `out/profiles/{checksum-bad,pcapng}/`).
- `<lab>/SHA256SUMS` — sha256 of every pcap/pcapng in that lab.
- `MANIFEST.tsv` — lab, mode, file, sha256, packets, tool+version, real-tool|reimplementation, note
  (all 28 traces).
