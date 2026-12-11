# Mechanism — ftp

Who is who: 198.51.100.130 = lab server (victim: OpenSSH/Dropbear, vsftpd or the Metasploit FTP reimplementation, tftpd-hpa, snmpd, BIND 9, HTTP 80/8080 or netcat 8080); 198.51.100.140 = client/attacker (generator).

Tool transfer over FTP: download of an inert .exe from a Metasploit-style FTP server (C2) and upload/download of an inert .exe between hosts via vsftpd, plus normal FTP file use.

```mermaid
sequenceDiagram
  participant G as generator 198.51.100.140
  participant V as victim 198.51.100.130
  G->>V: FTP (TCP 21) + passive data connections requests (mode-specific, see below)
  V-->>G: real server replies
```

Method: T1105: tnftp client RETR tool.exe from a reimplementation of Metasploit auxiliary/server/ftp (tag 6.4.0) reply strings. T1570: tnftp STOR/RETR of an inert .exe on a real vsftpd host (the msf FTP server refuses STOR, so lateral transfer uses a real FTP server).

## ftp-c2-download.pcap

tnftp to the Metasploit FTP server reimplementation: "220 FTP Server Ready", "230 Login OK", LIST, RETR tool.exe (inert MZ stub).

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: ftp-c2-download
  V-->>G: replies
```

## ftp-lateral-upload.pcap

tnftp STOR lateral_tool.exe (inert MZ stub) to a vsftpd host.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: ftp-lateral-upload
  V-->>G: replies
```

## ftp-lateral-download.pcap

tnftp RETR tool.exe (inert MZ stub) from a vsftpd host.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: ftp-lateral-download
  V-->>G: replies
```

## ftp-benign.pcap

tnftp to vsftpd: LIST, RETR report-2025-q1.txt, STOR notes-upload.txt.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: ftp-benign
  V-->>G: replies
```

## References

- T1105: https://attack.mitre.org/techniques/T1105/
- T1570: https://attack.mitre.org/techniques/T1570/
- Metasploit Framework 6.4.0 (commit b461f08ba3814614508938451552cffc33ac3c68): https://github.com/rapid7/metasploit-framework/tree/6.4.0
