# Mission: A network device fetching (or an attacker writing) an OS image over TFTP from a spoofed TFTP server, plus a normal TFTP config fetch.
- Scope: issue #91 batch 3 group G4, dataset capture(s) T1542.005-Pre-OS_Boot-TFTP; traces for separate Snort 3 / Suricata 7 / MMT-Security rule writers (this lab writes no rule).
- Consumer: calling agent (issue #91 batch-3 rule writers).
- Protocol: TFTP over UDP 69 + ephemeral ports.
- Standards: ATT&CK T1542.005 Pre-OS Boot: TFTP Boot (https://attack.mitre.org/techniques/T1542/005/). CVE none.
- Method: tftp-hpa client fetches a (inert) OS image from the rogue tftpd-hpa server, or uploads a modified image with WRQ (dataset row: "Modify an operating system image by spoofing a TFTP server", tool SSH: the SSH step that points the device at the server is not in the TFTP capture).
- Tool modes: tftp-os-image, tftp-os-upload, tftp-config (one trace per mode).
- Tool version: tftp-hpa 5.2 client and server (Ubuntu 24.04).
- Era: 2024-01..2026-05 (US26 collection window); Ubuntu 24.04 (noble, 2024-04) packages.
- Traces: tftp-os-image.pcap — RRQ c2960x-universalk9-mz.152-7.E6.bin (octet), ~97 DATA blocks of an inert 48 KiB image from the rogue server.
- Traces: tftp-os-upload.pcap — WRQ c2960x-universalk9-mz.152-7.E6.bin: an inert modified image written to the TFTP server.
- Traces: tftp-config.pcap — RRQ startup-config.txt (netascii): normal config fetch.
- Generator: lab (real servers and clients; reimplementations only where the dataset tool is Metasploit, see mechanism.md).
- Server/client: victim built from server-image (ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391); generator built from client-image (same base).
- Stand-ins: 198.51.100.130 = lab server (victim); 198.51.100.140 = client/attacker (generator). RFC 5737 TEST-NET, not IoCs.
- Destination: ~/experiments/attack-us26-b3/labs/G4/attack-us26-b3-g4-tftp; traces copied to ~/experiments/attack-us26-b3/traces/attack-us26-b3-g4-tftp/.
- Out of scope: exploits, shellcode, real malware, real credentials; executables are inert MZ stubs.

## Log
- 2026-12-06: created for issue #91 batch 3 (G4).
