# samba-ad (attack-us26-b3 G1) — mechanism

## Who is who
- **victim** 203.0.113.100 (dc.lab.test) — a real Samba 4.19.5 Active Directory Domain Controller for the synthetic realm LAB.TEST, provisioned fresh at container start. Hosts SMB (445), LDAP (389), Kerberos (88), DCE/RPC (135 + named pipes) and a [data] file share with inert decoy files.
- **generator** 203.0.113.110 — a Debian 12 domain client with impacket 0.12.0, smbclient, ldap-utils and krb5-user; it issues one technique's client requests per mode and exits.
- **capture** — tcpdump in the cyberlab tools image, sharing the victim's network namespace, filtering host 203.0.113.110.

All accounts/passwords (Administrator:Passw0rd!Lab123, labuser) are throwaway lab values on an internal, egress-free Docker bridge. The DC answers or refuses each request; per the mission the **client request on the wire is the detection marker**.

```mermaid
sequenceDiagram
  participant C as client 203.0.113.110
  participant DC as Samba DC 203.0.113.100
  C->>DC: SMB2 TREE_CONNECT + CREATE/READ (T1039 collection)
  C->>DC: WINREG bind + SetValue opnum 22 (T1112)
  C->>DC: LDAP add nTDSDSA + DRSUAPI opnum 5 (T1207 DCShadow)
  C->>DC: LDAP groupPolicyContainer + SYSVOL gpt.ini (T1615)
  DC-->>C: reply or refusal (request is the marker)
```

## smb-collection.pcap
T1039: smbclient maps //dc/data (net use), lists it, then recurses mget over every inert decoy file (finance-2026.xlsx, clients.csv, passwords.txt, reports\report.docx, reports\q4-notes.txt). Marker: SMB2 TREE_CONNECT to the data share plus several SMB2 CREATE/READ (bulk collection).

## smb-collection-benign.pcap
Benign SMB on the same share: a single expected get of report.docx (normal file copy). Protocol present, no bulk file sweep.

## winreg-modify.pcap
T1112: impacket reg add (real tool) OpenLocalMachine + BaseRegOpenKey; then an impacket rrp SetValue path forces the write markers the Samba DC otherwise refuses: BaseRegCreateKey (opnum 6) and BaseRegSetValue (opnum 22) over \pipe\winreg (bind 338cd001-2244-31f1-aaaa-900038001003).

## winreg-query.pcap
Benign remote-registry read: impacket reg query — WINREG bind + OpenLocalMachine (opnum 2) + BaseRegOpenKey (15) + EnumKey/EnumValue (9/10). No SetValue.

## dcshadow.pcap
T1207 DCShadow reimplementation: an LDAP add of a rogue nTDSDSA/server object in the Configuration NC (rogue-DC registration) and a DRSUAPI bind (e3514235-...) + raw IDL_DRSReplicaAdd (opnum 5) replication-push request. Samba refuses both; the LDAP ADD (objectClass nTDSDSA) and the opnum-5 request PDU are the markers. impacket 0.12.0 has no DRSReplicaAdd stub, so opnum 5 is sent directly; reproduces the mimikatz lsadump::dcshadow wire markers.

## gpo-discovery.pcap
T1615 reimplementation of Get-GPO/gpresult wire behaviour: an LDAP search (objectClass=groupPolicyContainer) returning gPCFileSysPath, then an SMB2 read of \\dc\sysvol\lab.test\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\GPT.INI. The wire resembles legitimate Group Policy processing; writers decide whether to rule on it.

## benign.pcap
Normal domain activity on the same DC: Kerberos logon (kinit), smbclient sysvol listing + file write/read, LDAP labuser lookup, samba-tool query. No WINREG/DRSUAPI/groupPolicyContainer markers.

## References
- T1039 Data from Network Shared Drive — https://attack.mitre.org/techniques/T1039/
- T1112 Modify Registry — https://attack.mitre.org/techniques/T1112/
- T1207 Rogue Domain Controller (DCShadow) — https://attack.mitre.org/techniques/T1207/
- T1615 Group Policy Discovery — https://attack.mitre.org/techniques/T1615/
- MS-RRP (Windows Remote Registry Protocol); MS-DRSR (Directory Replication Service); impacket https://github.com/fortra/impacket
