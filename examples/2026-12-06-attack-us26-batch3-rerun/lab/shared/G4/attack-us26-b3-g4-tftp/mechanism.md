# Mechanism — tftp

Who is who: 198.51.100.130 = lab server (victim: OpenSSH/Dropbear, vsftpd or the Metasploit FTP reimplementation, tftpd-hpa, snmpd, BIND 9, HTTP 80/8080 or netcat 8080); 198.51.100.140 = client/attacker (generator).

A network device fetching (or an attacker writing) an OS image over TFTP from a spoofed TFTP server, plus a normal TFTP config fetch.

```mermaid
sequenceDiagram
  participant G as generator 198.51.100.140
  participant V as victim 198.51.100.130
  G->>V: TFTP over UDP 69 + ephemeral ports requests (mode-specific, see below)
  V-->>G: real server replies
```

Method: tftp-hpa client fetches a (inert) OS image from the rogue tftpd-hpa server, or uploads a modified image with WRQ (dataset row: "Modify an operating system image by spoofing a TFTP server", tool SSH: the SSH step that points the device at the server is not in the TFTP capture).

## tftp-os-image.pcap

RRQ c2960x-universalk9-mz.152-7.E6.bin (octet), ~97 DATA blocks of an inert 48 KiB image from the rogue server.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: tftp-os-image
  V-->>G: replies
```

## tftp-os-upload.pcap

WRQ c2960x-universalk9-mz.152-7.E6.bin: an inert modified image written to the TFTP server.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: tftp-os-upload
  V-->>G: replies
```

## tftp-config.pcap

RRQ startup-config.txt (netascii): normal config fetch.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: tftp-config
  V-->>G: replies
```

## References

- T1542.005: https://attack.mitre.org/techniques/T1542/005/
- T1542: https://attack.mitre.org/techniques/T1542/
- Metasploit Framework 6.4.0 (commit b461f08ba3814614508938451552cffc33ac3c68): https://github.com/rapid7/metasploit-framework/tree/6.4.0
