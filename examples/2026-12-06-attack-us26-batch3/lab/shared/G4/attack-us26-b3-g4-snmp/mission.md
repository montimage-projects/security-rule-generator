# Mission: SNMP MIB collection from a net-snmp agent by a reimplementation of Metasploit snmp_enum, plus normal NMS polling.
- Scope: issue #91 batch 3 group G4, dataset capture(s) T1602.001-Data_from_Configuration_Repository-SNMP; traces for separate Snort 3 / Suricata 7 / MMT-Security rule writers (this lab writes no rule).
- Consumer: calling agent (issue #91 batch-3 rule writers).
- Protocol: SNMP over UDP 161.
- Standards: ATT&CK T1602.001 Data from Configuration Repository: SNMP (MIB Dump) (https://attack.mitre.org/techniques/T1602/001/). CVE-1999-0517 (default community; cited by snmp_enum.rb). CAPEC not checked.
- Method: Metasploit auxiliary/scanner/snmp/snmp_enum (tag 6.4.0) request sequence reimplemented in Python: SNMPv1, community public, one GetRequest per scalar, multi-varbind GetNext walks; walks capped at 40 rows (departure, trace size).
- Tool modes: snmp-enum, snmp-nms, snmp-nms-public (one trace per mode).
- Tool version: Metasploit Framework 6.4.0 (2024-03) snmp_enum, reimplemented; net-snmp 5.9.4 agent and snmpget.
- Era: 2024-01..2026-05 (US26 collection window); Ubuntu 24.04 (noble, 2024-04) packages.
- Traces: snmp-enum.pcap — snmp_enum reimplementation: SNMPv1 public GetRequests (sysName.0 first) and GetNext walks of ifTable, ipAddrTable, ipRouteTable, tcpConnTable, udpTable, hrStorage, hrDevice, hrSWInstalled, hrSWRun.
- Traces: snmp-nms.pcap — NMS poller: 5 rounds of SNMPv2c GetRequest (sysUpTime, ifInOctets.1, ifOutOctets.1), community lab-nms-ro.
- Traces: snmp-nms-public.pcap — NMS poller using SNMPv1 community public: 5 GetRequests for sysUpTime/ifInOctets.1 (hard negative: same community and version as the attack, no walk).
- Generator: lab (real servers and clients; reimplementations only where the dataset tool is Metasploit, see mechanism.md).
- Server/client: victim built from server-image (ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391); generator built from client-image (same base).
- Stand-ins: 198.51.100.130 = lab server (victim); 198.51.100.140 = client/attacker (generator). RFC 5737 TEST-NET, not IoCs.
- Destination: ~/experiments/attack-us26-b3/labs/G4/attack-us26-b3-g4-snmp; traces copied to ~/experiments/attack-us26-b3/traces/attack-us26-b3-g4-snmp/.
- Out of scope: exploits, shellcode, real malware, real credentials; executables are inert MZ stubs.

## Log
- 2026-12-06: created for issue #91 batch 3 (G4).
