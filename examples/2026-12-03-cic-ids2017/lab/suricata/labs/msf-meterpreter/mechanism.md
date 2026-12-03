# Mechanism: Metasploit Meterpreter reverse_tcp session stage (Infiltration)

**Who is who (ROLES):** in this lab the `victim` service is the **attacker's** Metasploit multi/handler (the TCP listener on 4444); the `generator` service is the **compromised host** (a stand-in for the CIC-IDS2017 Windows Vista victim) that opens the reverse connection. This inversion is because a reverse_tcp shell has the compromised host connect out to the attacker's listener. The `generator` reads the staged payload and executes nothing (cyberlab safety rule 2): only the bytes a detector sees are on the wire. Docker gives them new addresses on every run.

```mermaid
sequenceDiagram
  participant C as Compromised host (generator)
  participant H as Metasploit handler (victim service)
  C->>H: TCP connect to 4444 (reverse_tcp)
  H-->>C: 4-byte little-endian length, then the staged reflective-loader DLL (~207 KB)
  Note over C,H: the stage begins with the MZ bootstrap, the emulator discards it and never runs it
```

How it works: Metasploit's exploit/multi/handler, on accepting the reverse connection, sends a 4-byte length prefix then the second-stage payload (the metsrv reflective DLL). The stage begins with a tiny bootstrap: for x86 `4d 5a e8 00 00 00 00 5b 52 45 55 89 e5` (dec ebp 'M', pop edx 'Z', call $+5, pop ebx, ..., then add ebx,<ReflectiveLoader offset>); for x64 `4d 5a 41 52 55 48 89 e5 48 83 ec 20` (MZ, push r10, push rbp, mov rbp rsp, sub rsp 32). What a detector keys on: that bootstrap, which no ordinary PE download carries (a normal PE starts `4d 5a 90 00`). Rules 1094030 (x86) and 1094031 (x64).

## attack.pcap
```mermaid
sequenceDiagram
  participant C as Compromised host
  participant H as MSF handler (x86)
  C->>H: connect 4444
  H-->>C: len(207031) + stage 4d 5a e8 00 00 00 00 5b ...
```
Real MSF 6.5.13 windows/meterpreter/reverse_tcp stage; rule 1094030 fires.

## attack-x64.pcap
```mermaid
sequenceDiagram
  participant C as Compromised host
  participant H as MSF handler (x64)
  C->>H: connect 4444
  H-->>C: len + stage 4d 5a 41 52 55 48 89 e5 48 83 ec 20 ...
```
Real MSF 6.5.13 windows/x64/meterpreter/reverse_tcp stage; rule 1094031 fires.

## benign.pcap
```mermaid
sequenceDiagram
  participant C as Client
  participant S as Server
  C->>S: connect 4444
  S-->>C: len + ordinary Windows PE (4d 5a 90 00 03 00 ...)
```
A benign length-prefixed PE download (normal MZ/DOS header) on the same port; rules 1094030-1094031 stay silent.

## References
- [MITRE ATT&CK T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/) — the compromise via a downloaded file
- [MITRE ATT&CK T1095 Non-Application Layer Protocol](https://attack.mitre.org/techniques/T1095/) — the raw-TCP C2 channel
- [Metasploit Framework](https://github.com/rapid7/metasploit-framework) — lib/msf/core/payload/windows/meterpreter_loader.rb (x86) and x64/meterpreter_loader.rb (the asm_invoke_metsrv bootstrap)
