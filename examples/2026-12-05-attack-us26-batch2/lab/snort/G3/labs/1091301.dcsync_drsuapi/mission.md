# Mission: DCSync DRSUAPI replication requests (crafted) and benign DRSUAPI name lookups
- Scope: crafted (synthetic) traces for Snort 3 rule(s) 1091301 (issue #91 batch 2, group G3, T1003.006)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091301
- Protocol: DCE/RPC over TCP (ncacn_ip_tcp): endpoint mapper 135, DRSUAPI on dynamic port 49667
- Standards: T1003.006 OS Credential Dumping: DCSync (attack.mitre.org/techniques/T1003/006/, fetched 2026-12-05); MS-DRSR via impacket drsuapi.py (interface e3514235-4b06-11d1-ab04-00c04fc2dcd2 v4.0, IDL_DRSGetNCChanges opnum 3); no CVE
- Method: mimikatz lsadump::dcsync (gentilkiwi/mimikatz kuhl_m_lsadump_dc.c: ncacn_ip_tcp binding to the DC, DRSCrackNames/DRSDomainControllerInfo lookups, DRSBind, IDL_DRSGetNCChanges, DRSUnbind) re-expressed as DCE/RPC PDUs with zero-filled stubs
- Traces: attack-tcp.pcap — epmapper lookup, DRSUAPI bind, DRSCrackNames, DRSDomainControllerInfo, DRSBind, 2 x IDL_DRSGetNCChanges (opnum 3), DRSUnbind; no auth verifier (mode attack-tcp)
- Traces: attack-tcp-sealed.pcap — the same calls with an auth verifier at RPC_C_AUTHN_LEVEL_PKT_PRIVACY (6) on bind, bind_ack, requests and responses (zero-filled placeholder tokens) (mode attack-tcp-sealed)
- Traces: benign.pcap — two DRSUAPI sessions (plain and packet privacy) doing DRSBind, DRSCrackNames, DRSDomainControllerInfo, DRSUnbind, no replication (mode benign)
- Generator: crafted — single-message protocol markers (interface UUID, opnum, command, header field); no runnable benign implementation of the attack tool is used, and the evidence policy asks for inert traces; timing, rate and segmentation are not claimed
- Destination: labs/1091301.dcsync_drsuapi in the scratch rules repo ~/experiments/attack-us26-b2/rulegen/snort-G3/repo; copied to examples/2026-12-05-attack-us26-batch2/lab/snort/G3/
- Out of scope: working exploit payloads, shellcode, real credentials, encrypted SMB3 sessions

## Log
- 2026-12-05: snort-G3 issue #91 batch 2 → attack-tcp.pcap, attack-tcp-sealed.pcap, benign.pcap
