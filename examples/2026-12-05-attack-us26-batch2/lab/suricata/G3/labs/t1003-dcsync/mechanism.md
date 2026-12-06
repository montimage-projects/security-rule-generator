# Mechanism: DCSync with MS-DRSR IDL_DRSGetNCChanges

**Who is who:** the attacker is 10.0.0.15, a domain-joined workstation running a DCSync client (mimikatz lsadump::dcsync); the victim is 10.0.0.10, the domain controller. Crafted traces (synthetic, `gen.py`, standard library only): fixed addresses, named in each trace's Roles line.

```mermaid
sequenceDiagram
  participant A as 10.0.0.15 (DCSync client)
  participant DC as 10.0.0.10 (domain controller)
  A->>DC: TCP 135 bind EPM, ept_map(drsuapi)
  DC-->>A: port 49667
  A->>DC: TCP 49667 bind drsuapi v4.0 (NTLMSSP, privacy)
  A->>DC: IDL_DRSBind (opnum 0)
  A->>DC: IDL_DRSGetNCChanges (opnum 3) for krbtgt
  DC-->>A: replicated secrets (encrypted)
```

DCSync asks a domain controller to replicate an account object exactly as another DC would, with the directory replication RPC interface (MS-DRSR drsuapi). The request that returns the secrets is IDL_DRSGetNCChanges (opnum 3). Packet privacy hides the stub, but the bind (interface UUID) and each request header (opnum) stay in clear. A detector keys on a drsuapi bind followed by an opnum-3 request in the same connection; only domain controllers replicate, so the same request from a workstation is DCSync.

## attack.pcap
Roles: attacker = 10.0.0.15, victim = 10.0.0.10

```mermaid
sequenceDiagram
  participant A as 10.0.0.15
  participant DC as 10.0.0.10
  A->>DC: EPM lookup, drsuapi bind, AUTH3, opnums 0, 16, 12, 3, 3, 1
```

Rule 1092360 fires. Synthetic (crafted).

## benign.pcap
Roles: client = 10.0.0.15, server = 10.0.0.10

```mermaid
sequenceDiagram
  participant C as 10.0.0.15
  participant DC as 10.0.0.10
  C->>DC: EPM lookup, drsuapi bind, AUTH3, opnums 0 and 12
```

A client translating names with DRSCrackNames: no GetNCChanges, rule 1092360 stays silent. Synthetic (crafted).

## References
- [T1003.006](https://attack.mitre.org/techniques/T1003/006/) — DCSync
- [Stamus Networks lateral movement ruleset](https://ti.stamus-networks.io/open/stamus-lateral-rules.tar.gz) — drsuapi UUID, IDL_DRSGetNCChanges opnum 3
- [Active Directory DCSync: Deconstructing MS-DRSR](https://blogs.redwan.work/2026/09/active-directory-dcsync-deconstructing.html) — dynamic TCP endpoint via EPM, packet privacy
