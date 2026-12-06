# Mission: DCSync (mimikatz lsadump::dcsync) over MS-DRSR: endpoint-mapper lookup, drsuapi bind with packet privacy and IDL_DRSGetNCChanges requests, and a benign drsuapi name translation
- Scope: MS-DRSR drsuapi replication requests from a non-DC client (DCSync), for Suricata rule 1092360 (helper 1092361)
- Consumer: suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh --attack/--benign for rules 1092360 (helper 1092361)
- Protocol: DCERPC over TCP 135 (endpoint mapper) and a dynamic TCP port (49667)
- Standards: T1003.006 OS Credential Dumping: DCSync (attack.mitre.org)
- Method: MS-DRSR interface e3514235-4b06-11d1-ab04-00c04fc2dcd2 v4.0, IDL_DRSBind opnum 0, IDL_DRSGetNCChanges opnum 3 (Stamus Networks lateral ruleset, MS-DRSR write-up at blogs.redwan.work) → gen.py writes the header sequence with opaque (privacy) stubs
- Tool modes: mimikatz = lsadump::dcsync /user:krbtgt — one GetNCChanges per account, here two requests; /all — not traced separately: the same opnum repeated
- Traces: attack.pcap — lsadump::dcsync: EPM ept_map on 135, drsuapi bind with NTLMSSP auth, AUTH3, DRSBind, DRSDomainControllerInfo, DRSCrackNames, 2 x DRSGetNCChanges, DRSUnbind; rule 1092360 fires
- Traces: benign.pcap: drsuapi bind, DRSBind and DRSCrackNames only (name translation); rule 1092360 stays silent
- Generator: crafted — no runnable Windows server or tool in the lab (Windows-only protocol endpoints and offensive tools); the rules key on header fields and fixed byte markers of single messages, which a crafted trace carries deterministically. Timing and segmentation are not claimed.
- Destination: labs/t1003-dcsync
- Out of scope: credential material: every stub byte is filler; Kerberos-authenticated variant

## Log
- 2026-12-05: suricata-G3 request → attack.pcap, benign.pcap
