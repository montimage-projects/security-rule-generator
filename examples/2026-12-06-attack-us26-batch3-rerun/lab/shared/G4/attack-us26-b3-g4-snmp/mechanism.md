# Mechanism — snmp

Who is who: 198.51.100.130 = lab server (victim: OpenSSH/Dropbear, vsftpd or the Metasploit FTP reimplementation, tftpd-hpa, snmpd, BIND 9, HTTP 80/8080 or netcat 8080); 198.51.100.140 = client/attacker (generator).

SNMP MIB collection from a net-snmp agent by a reimplementation of Metasploit snmp_enum, plus normal NMS polling.

```mermaid
sequenceDiagram
  participant G as generator 198.51.100.140
  participant V as victim 198.51.100.130
  G->>V: SNMP over UDP 161 requests (mode-specific, see below)
  V-->>G: real server replies
```

Method: Metasploit auxiliary/scanner/snmp/snmp_enum (tag 6.4.0) request sequence reimplemented in Python: SNMPv1, community public, one GetRequest per scalar, multi-varbind GetNext walks; walks capped at 40 rows (departure, trace size).

## snmp-enum.pcap

snmp_enum reimplementation: SNMPv1 public GetRequests (sysName.0 first) and GetNext walks of ifTable, ipAddrTable, ipRouteTable, tcpConnTable, udpTable, hrStorage, hrDevice, hrSWInstalled, hrSWRun.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: snmp-enum
  V-->>G: replies
```

## snmp-nms.pcap

NMS poller: 5 rounds of SNMPv2c GetRequest (sysUpTime, ifInOctets.1, ifOutOctets.1), community lab-nms-ro.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: snmp-nms
  V-->>G: replies
```

## snmp-nms-public.pcap

NMS poller using SNMPv1 community public: 5 GetRequests for sysUpTime/ifInOctets.1 (hard negative: same community and version as the attack, no walk).

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: snmp-nms-public
  V-->>G: replies
```

## References

- T1602.001: https://attack.mitre.org/techniques/T1602/001/
- T1602: https://attack.mitre.org/techniques/T1602/
- CVE-1999-0517: https://www.cve.org/CVERecord?id=CVE-1999-0517
- Metasploit Framework 6.4.0 (commit b461f08ba3814614508938451552cffc33ac3c68): https://github.com/rapid7/metasploit-framework/tree/6.4.0
