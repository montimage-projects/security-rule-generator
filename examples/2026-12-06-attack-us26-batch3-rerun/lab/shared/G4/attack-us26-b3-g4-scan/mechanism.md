# Mechanism — scan

Who is who: 198.51.100.130 = lab server (victim: OpenSSH/Dropbear, vsftpd or the Metasploit FTP reimplementation, tftpd-hpa, snmpd, BIND 9, HTTP 80/8080 or netcat 8080); 198.51.100.140 = client/attacker (generator).

Real nmap 7.94SVN host and port discovery against a Linux host running real services, plus normal client use of the same host.

```mermaid
sequenceDiagram
  participant G as generator 198.51.100.140
  participant V as victim 198.51.100.130
  G->>V: ARP, TCP (21/22/53/80/8080 open) requests (mode-specific, see below)
  V-->>G: real server replies
```

Method: nmap -sn ARP sweep of the lab /27, and nmap -sS -sV --version-light --top-ports 100 against the server (the dataset row: "Service and port discovery", tool nmap).

## nmap-sweep.pcap

nmap -n -sn 198.51.100.128/27: ARP who-has for every address of the /27, one reply from the server.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: nmap-sweep
  V-->>G: replies
```

## nmap-scan.pcap

nmap -n -Pn -sS -sV --version-light --top-ports 100: SYN to ~100 ports, RST/ACK from closed ports, SYN/ACK from 21/22/53/80/8080, then -sV service probes.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: nmap-scan
  V-->>G: replies
```

## scan-benign.pcap

three HTTP GETs on 80, one DNS lookup, one GET on 8080: normal use of the same host.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: scan-benign
  V-->>G: replies
```

## References

- T1018: https://attack.mitre.org/techniques/T1018/
- T1046: https://attack.mitre.org/techniques/T1046/
- CAPEC-300: https://capec.mitre.org/data/definitions/300.html
- Metasploit Framework 6.4.0 (commit b461f08ba3814614508938451552cffc33ac3c68): https://github.com/rapid7/metasploit-framework/tree/6.4.0
