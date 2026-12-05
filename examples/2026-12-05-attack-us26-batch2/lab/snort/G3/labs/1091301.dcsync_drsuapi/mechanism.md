# Mechanism: DCSync DRSUAPI replication requests (crafted) and benign DRSUAPI name lookups

**Who is who:** client = 10.26.3.21 (domain-joined host running the DCSync tool); server = 10.26.3.10 (domain controller). Crafted traces: addresses are fixed by the generator.

mimikatz lsadump::dcsync (gentilkiwi/mimikatz kuhl_m_lsadump_dc.c: ncacn_ip_tcp binding to the DC, DRSCrackNames/DRSDomainControllerInfo lookups, DRSBind, IDL_DRSGetNCChanges, DRSUnbind) re-expressed as DCE/RPC PDUs with zero-filled stubs.

## attack-tcp.pcap
Roles: client = 10.26.3.21, server = 10.26.3.10

Crafted (synthetic) by `python3 gen_dcsync.py attack-tcp` with wire.py frame builders: epmapper lookup, DRSUAPI bind, DRSCrackNames, DRSDomainControllerInfo, DRSBind, 2 x IDL_DRSGetNCChanges (opnum 3), DRSUnbind; no auth verifier.

## attack-tcp-sealed.pcap
Roles: client = 10.26.3.21, server = 10.26.3.10

Crafted (synthetic) by `python3 gen_dcsync.py attack-tcp-sealed` with wire.py frame builders: the same calls with an auth verifier at RPC_C_AUTHN_LEVEL_PKT_PRIVACY (6) on bind, bind_ack, requests and responses (zero-filled placeholder tokens).

## benign.pcap
Roles: client = 10.26.3.21, server = 10.26.3.10

Crafted (synthetic) by `python3 gen_dcsync.py benign` with wire.py frame builders: two DRSUAPI sessions (plain and packet privacy) doing DRSBind, DRSCrackNames, DRSDomainControllerInfo, DRSUnbind, no replication.
