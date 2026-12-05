# Mission: remote session discovery with qwinsta/quser over MS-TSTS (legacy RpcWinStationEnumerate and LSM TermSrvEnumeration) on SMB2 named pipes, and benign net view / workstation RPC
- Scope: MS-TSTS session enumeration over SMB2 named pipes, for Suricata rules 1092370 and 1092371 (helpers 1092372, 1092373)
- Consumer: suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh --attack/--benign for rules 1092370, 1092371
- Protocol: DCERPC over SMB2 named pipes, TCP 445
- Standards: T1033 System Owner/User Discovery (attack.mitre.org)
- Method: [MS-TSTS] section 1.9 Standards Assignments (LegacyApi 5ca4a760-ebb1-11cf-8611-00a0245420ed on \PIPE\Ctx_WinStation_API_service, TermSrvEnumeration 88143fd0-c28d-4b2b-8fef-8d882f6a9390 on \PIPE\LSM_API_service), RpcWinStationEnumerate opnum 3, RpcOpenEnum opnum 0 → gen.py writes the SMB2 session, pipe open, bind and requests
- Tool modes: qwinsta/quser /server = WinStation legacy enumeration (Ctx_WinStation_API_service) and LSM enumeration (LSM_API_service) — MS-TSTS; one trace each
- Traces: attack-legacy.pcap — legacy: open Ctx_WinStation_API_service, bind LegacyApi, RpcWinStationOpenServer, RpcWinStationEnumerate; rule 1092370 fires
- Traces: attack-lsm.pcap — LSM: open LSM_API_service, bind TermSrvEnumeration, RpcOpenEnum, RpcGetEnumResult; rule 1092371 fires
- Traces: benign.pcap: srvsvc NetrShareEnum and wkssvc NetrWkstaGetInfo on the same server; both rules stay silent
- Generator: crafted — no runnable Windows server or tool in the lab (Windows-only protocol endpoints and offensive tools); the rules key on header fields and fixed byte markers of single messages, which a crafted trace carries deterministically. Timing and segmentation are not claimed.
- Destination: labs/t1033-qwinsta
- Out of scope: session data: every stub byte is filler

## Log
- 2026-12-05: suricata-G3 request → attack-legacy.pcap, attack-lsm.pcap, benign.pcap
