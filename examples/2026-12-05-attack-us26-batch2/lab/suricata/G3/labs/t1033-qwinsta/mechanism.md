# Mechanism: qwinsta / quser remote session enumeration (MS-TSTS)

**Who is who:** the attacker is 10.0.0.15 running qwinsta /server; the victim is 10.0.0.20, a Remote Desktop host. Crafted traces (synthetic, `gen.py`, standard library only): fixed addresses, named in each trace's Roles line.

```mermaid
sequenceDiagram
  participant A as 10.0.0.15 (qwinsta)
  participant V as 10.0.0.20 (RDS host)
  A->>V: SMB2 session, tree IPC$
  A->>V: CREATE \PIPE\Ctx_WinStation_API_service
  A->>V: bind 5ca4a760 (LegacyApi)
  A->>V: RpcWinStationEnumerate (opnum 3)
  V-->>A: session list
```

qwinsta and quser list the sessions of a remote host through the Terminal Services runtime RPC interfaces ([MS-TSTS]): the legacy WinStation interface on \PIPE\Ctx_WinStation_API_service (RpcWinStationEnumerate) or the LSM enumeration interface on \PIPE\LSM_API_service (RpcOpenEnum, RpcGetEnumResult). The bind carries the interface UUID and each request its opnum in clear. Suricata 7.0.17 parses DCERPC inside SMB only for a fixed list of pipe names that excludes these two, so the rules match the bind and request bytes in the SMB stream.

## attack-legacy.pcap
Roles: attacker = 10.0.0.15, victim = 10.0.0.20

```mermaid
sequenceDiagram
  participant A as 10.0.0.15
  participant V as 10.0.0.20
  A->>V: Ctx_WinStation_API_service, bind LegacyApi, opnums 0, 3, 1
```

Rule 1092370 fires. Synthetic (crafted).

## attack-lsm.pcap
Roles: attacker = 10.0.0.15, victim = 10.0.0.20

```mermaid
sequenceDiagram
  participant A as 10.0.0.15
  participant V as 10.0.0.20
  A->>V: LSM_API_service, bind TermSrvEnumeration, opnums 0, 5, 1
```

Rule 1092371 fires. Synthetic (crafted).

## benign.pcap
Roles: client = 10.0.0.15, server = 10.0.0.20

```mermaid
sequenceDiagram
  participant C as 10.0.0.15
  participant V as 10.0.0.20
  C->>V: srvsvc NetrShareEnum, wkssvc NetrWkstaGetInfo
```

Both rules stay silent. Synthetic (crafted).

## References
- [T1033](https://attack.mitre.org/techniques/T1033/) — System Owner/User Discovery
- [MS-TSTS Standards Assignments](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/4f5ff568-2887-4c50-8b36-38bb85170b58) — interface UUIDs and pipes
- [MS-TSTS RpcWinStationEnumerate (Opnum 3)](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/fa654a9c-a67f-4e58-9fa7-5dd0ae6305a1)
- [MS-TSTS TermSrvEnumeration](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/635a479c-7213-426f-b6be-ffbe381c6302) — RpcOpenEnum opnum 0
- [qwinsta](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/qwinsta) — command reference
