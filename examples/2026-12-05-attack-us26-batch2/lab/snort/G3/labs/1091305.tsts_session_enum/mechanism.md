# Mechanism: Remote session enumeration (quser/qwinsta) over MS-TSTS named pipes (crafted) and benign SMB RPC

**Who is who:** client = 10.26.3.31 (admin workstation running quser/qwinsta); server = 10.26.3.40 (remote Windows host). Crafted traces: addresses are fixed by the generator.

quser /server:<host> and qwinsta /server:<host> call winsta.dll, which reaches the remote Terminal Services RPC interfaces over SMB named pipes; the generator writes SMB2 negotiate, NTLMSSP session setup with placeholder tokens, IPC$ tree connect, pipe CREATE, bind (WRITE/READ), calls (IOCTL FSCTL_PIPE_TRANSCEIVE) with zero stubs.

## attack-legacy.pcap
Roles: client = 10.26.3.31, server = 10.26.3.40

Crafted (synthetic) by `python3 gen_tsts.py attack-legacy` with wire.py frame builders: LegacyApi: RpcWinStationOpenServer, RpcWinStationEnumerate (3), 2 x RpcWinStationQueryInformation (5), CloseServer.

## attack-legacy-sealed.pcap
Roles: client = 10.26.3.31, server = 10.26.3.40

Crafted (synthetic) by `python3 gen_tsts.py attack-legacy-sealed` with wire.py frame builders: the same with RPC packet privacy (auth level 6) placeholder verifiers.

## attack-lsm.pcap
Roles: client = 10.26.3.31, server = 10.26.3.40

Crafted (synthetic) by `python3 gen_tsts.py attack-lsm` with wire.py frame builders: TermSrvEnumeration RpcOpenEnum (0), RpcGetEnumResult (5), RpcCloseEnum; TermSrvSession RpcOpenSession, RpcGetSessionInformation.

## benign.pcap
Roles: client = 10.26.3.31, server = 10.26.3.40

Crafted (synthetic) by `python3 gen_tsts.py benign` with wire.py frame builders: srvsvc NetShareEnumAll, wkssvc NetrWkstaGetInfo, lsarpc calls, then a file read on a disk share.
