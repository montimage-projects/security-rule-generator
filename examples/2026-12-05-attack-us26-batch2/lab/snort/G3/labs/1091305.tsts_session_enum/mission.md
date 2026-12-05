# Mission: Remote session enumeration (quser/qwinsta) over MS-TSTS named pipes (crafted) and benign SMB RPC
- Scope: crafted (synthetic) traces for Snort 3 rule(s) 1091305, 1091306 (issue #91 batch 2, group G3, T1033)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091305, 1091306
- Protocol: SMB2 on TCP 445, DCE/RPC over named pipes \\pipe\\Ctx_WinStation_API_service and \\pipe\\LSM_API_service
- Standards: T1033 System Owner/User Discovery (attack.mitre.org/techniques/T1033/, fetched 2026-12-05); MS-TSTS via impacket tsts.py (LegacyApi 5ca4a760-ebb1-11cf-8611-00a0245420ed v1.0 opnums 0/1/3/5; TermSrvEnumeration 88143fd0-c28d-4b2b-8fef-8d882f6a9390 v1.0 opnums 0/1/5; TermSrvSession 484809d6-4239-471b-b5bc-61df8c23ac48); no CVE
- Method: quser /server:<host> and qwinsta /server:<host> call winsta.dll, which reaches the remote Terminal Services RPC interfaces over SMB named pipes; the generator writes SMB2 negotiate, NTLMSSP session setup with placeholder tokens, IPC$ tree connect, pipe CREATE, bind (WRITE/READ), calls (IOCTL FSCTL_PIPE_TRANSCEIVE) with zero stubs
- Traces: attack-legacy.pcap — LegacyApi: RpcWinStationOpenServer, RpcWinStationEnumerate (3), 2 x RpcWinStationQueryInformation (5), CloseServer (mode attack-legacy)
- Traces: attack-legacy-sealed.pcap — the same with RPC packet privacy (auth level 6) placeholder verifiers (mode attack-legacy-sealed)
- Traces: attack-lsm.pcap — TermSrvEnumeration RpcOpenEnum (0), RpcGetEnumResult (5), RpcCloseEnum; TermSrvSession RpcOpenSession, RpcGetSessionInformation (mode attack-lsm)
- Traces: benign.pcap — srvsvc NetShareEnumAll, wkssvc NetrWkstaGetInfo, lsarpc calls, then a file read on a disk share (mode benign)
- Generator: crafted — single-message protocol markers (interface UUID, opnum, command, header field); no runnable benign implementation of the attack tool is used, and the evidence policy asks for inert traces; timing, rate and segmentation are not claimed
- Destination: labs/1091305.tsts_session_enum in the scratch rules repo ~/experiments/attack-us26-b2/rulegen/snort-G3/repo; copied to examples/2026-12-05-attack-us26-batch2/lab/snort/G3/
- Out of scope: working exploit payloads, shellcode, real credentials, encrypted SMB3 sessions

## Log
- 2026-12-05: snort-G3 issue #91 batch 2 → attack-legacy.pcap, attack-legacy-sealed.pcap, attack-lsm.pcap, benign.pcap
