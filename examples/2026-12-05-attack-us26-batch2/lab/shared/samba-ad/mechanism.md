# Mechanism — Samba AD DC Windows-protocol markers

## Who is who
- **victim / server** `203.0.113.10` (dc.lab.test): a real Samba 4.19.5 Active Directory Domain Controller, synthetic realm LAB.TEST (NetBIOS LAB), provisioned fresh at container start. Serves Kerberos (88), LDAP (389), SMB2 (445), DCE/RPC endpoint mapper (135) and DRSUAPI over a dynamic ncacn_ip_tcp port. Accounts Administrator and labuser are throwaway lab credentials on the internal network.
- **generator / client** `203.0.113.32`: a Linux domain client with impacket 0.12.0, smbclient, ldapsearch and kinit. It issues the real attacker/administrator requests; each trace is one mode.
- **capture**: tcpdump in the tools image, in the DC's network namespace, filtering `host 203.0.113.32` (every client<->DC frame).

All traffic is cleartext: no TLS; SMB signing is on but SMB3 encryption is disabled server-side (`server smb encrypt = off`) so the DCE/RPC and named-pipe markers stay visible, and the LDAP server allows a cleartext simple bind (`ldap server require strong auth = no`) so the trust-discovery search filter is visible.

```mermaid
sequenceDiagram
  participant C as client 203.0.113.32
  participant DC as Samba AD DC 203.0.113.10
  C->>DC: SMB2 negotiate/session-setup (NTLMSSP or Kerberos)
  C->>DC: DCE/RPC bind (DRSUAPI / SVCCTL) or SMB2 pipe open (LSM) or LDAP search
  DC-->>C: reply or refusal (the client REQUEST is the detection marker)
```

## dcsync.pcap
impacket `secretsdump -just-dc-user krbtgt` binds DRSUAPI (e3514235-4b06-11d1-ab04-00c04fc2dcd2) over ncacn_ip_tcp and calls IDL_DRSGetNCChanges (opnum 3) to replicate krbtgt secrets. impacket 0.12.0 fails parsing Samba 4.19's DsCrackNames/DomainControllerInfo reply before reaching opnum 3, so a direct DsGetNCChanges call (same connection, sealed) emits opnum 3; the opnum sits in the cleartext PDU header even though the stub is sealed. Markers: DRSUAPI bind + opnum 3.

```mermaid
sequenceDiagram
  participant C as client
  participant DC as DC
  C->>DC: DCE/RPC bind DRSUAPI
  C->>DC: DRSBind
  C->>DC: DsGetNCChanges (opnum 3, sealed stub)
  DC-->>C: replication reply
```

## dcsync-nopriv.pcap
Same DRSUAPI bind but RPC auth level PKT_INTEGRITY (sign only, not sealed), so that the opnum-3 stub would be in cleartext. **Samba AD DC requires RPC packet privacy for DRSUAPI replication**: it refuses the GetNCChanges at integrity level, so the DsGetNCChanges request is not transmitted. The integrity-level DRSUAPI bind is captured; the unsealed opnum-3 stub cannot be produced against Samba (it would require a server that accepts unsealed replication, e.g. a misconfigured DC). Recorded, not worked around.

## psexec.pcap
impacket `services create/status/delete` binds SVCCTL (MS-SCMR, 367abb81-9844-35f1-ad32-98f038001003) over \\pipe\\svcctl and calls ROpenSCManagerW (opnum 15) and RCreateServiceW (opnum 12) with the service named PSEXESVC (UTF-16LE). Samba returns nca_s_op_rng_error / ERROR_SERVICE_DOES_NOT_EXIST; the client requests (SVCCTL bind, CreateServiceW opnum 15, PSEXESVC name) are the markers. No service binary is uploaded (detection strings, not a weapon).

## qwinsta.pcap
impacket `tstool qwinsta` opens the Terminal-Services Local Session Manager named pipe (LSM_API_service) over SMB2 to enumerate sessions. Samba lacks TermSrv and returns STATUS_OBJECT_NAME_NOT_FOUND; the SMB2 CREATE naming LSM_API_service is the session-enumeration marker.

## trust-discovery.pcap
`ldapsearch (objectClass=trustedDomain)` with a cleartext simple bind: the search filter string "trustedDomain" is visible on the wire. Then the same search with SASL GSSAPI sign+seal (filter encrypted, shown for contrast) and impacket GetADUsers (LDAP user enumeration). Marker: the cleartext trustedDomain LDAP search.

## share-removal.pcap
smbclient connects to \\DC\netlogon and \\DC\sysvol (SMB2 TREE_CONNECT, cmd 3) and disconnects (SMB2 TREE_DISCONNECT, cmd 4) — the net-use/delete equivalent.

## benign.pcap
Normal domain activity on the same DC: Kerberos AS/TGS logon (kinit), smbclient sysvol listing and file write/read, an LDAP labuser lookup, and a samba-tool query. No DRSUAPI opnum 3 and no SVCCTL CreateServiceW: the attack markers are absent.

## How to reproduce
Lab capture (not byte-for-byte reproducible): `cyberlab run samba-ad <mode>` re-provisions a fresh LAB.TEST DC and replays the client mode; an equivalent trace passes the same expectations. Addresses are fixed in docker-compose.yml.

## References
- ATT&CK T1003.006 Credential Dumping: DCSync — https://attack.mitre.org/techniques/T1003/006/
- ATT&CK T1569.002 System Services: Service Execution — https://attack.mitre.org/techniques/T1569/002/
- ATT&CK T1033 System Owner/User Discovery — https://attack.mitre.org/techniques/T1033/
- ATT&CK T1482 Domain Trust Discovery — https://attack.mitre.org/techniques/T1482/
- impacket (MS-DRSR DRSGetNCChanges, MS-SCMR, TSTS) — https://github.com/fortra/impacket
- MS-DRSR / DCE-RPC PDU header (opnum offset) — https://pubs.opengroup.org/onlinepubs/9629399/chap12.htm
