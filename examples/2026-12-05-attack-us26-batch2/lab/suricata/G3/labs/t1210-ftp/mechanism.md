# Mechanism: Metasploit FTP RCE triggers (vsftpd 2.3.4 backdoor CVE-2011-2523, ProFTPD 1.3.3c backdoor, ProFTPD mod_copy CVE-2015-3306)

**Who is who:** the attacker is the lab's `generator` service, a stdlib ftplib client sending the modules' trigger commands; the victim is the `victim` service, a patched ProFTPD. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as generator (Metasploit-style client)
  participant V as victim (ProFTPD)
  V-->>A: 220 banner
  A->>V: USER <rand>:)   (vsftpd 2.3.4 backdoor would open a shell on 6200)
  A->>V: HELP ACIDBITCHEZ (ProFTPD 1.3.3c backdoor would spawn a root shell)
  A->>V: SITE CPFR /proc/self/cmdline, SITE CPTO /tmp/.<?php ...?> (mod_copy writes a PHP file)
  V-->>A: replies (patched server: nothing happens)
```

Each module triggers its vulnerability with one recognisable control-channel command: a user name ending in ":)" (vsftpd 2.3.4 backdoor), the literal "HELP ACIDBITCHEZ" (ProFTPD 1.3.3c tarball backdoor), and unauthenticated SITE CPFR/CPTO copying /proc/self/cmdline into a file named after PHP code (mod_copy). A detector keys on those command lines; normal clients never send them. The lab sends the commands to a real but patched server; the PHP text is an inert marker.

## attack-vsftpd.pcap

```mermaid
sequenceDiagram
  participant A as generator
  participant V as victim
  A->>V: USER x7Kq:), PASS lab
```

Rule 1092330 fires. Lab capture.

## attack-proftpd.pcap

```mermaid
sequenceDiagram
  participant A as generator
  participant V as victim
  A->>V: HELP ACIDBITCHEZ (twice: check and exploit)
```

Rule 1092331 fires. Lab capture.

## attack-modcopy.pcap

```mermaid
sequenceDiagram
  participant A as generator
  participant V as victim
  A->>V: SITE CPFR /proc/self/cmdline, SITE CPTO /tmp/.<?php ... ?>, SITE CPFR /tmp/.<?php ... ?>, SITE CPTO /var/www/html/lab.php
```

Rule 1092332 fires. Lab capture.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as generator
  participant V as victim
  C->>V: USER/PASS (230), PWD, LIST, RETR, SITE CHMOD, HELP, HELP SITE, QUIT
```

All three rules stay silent. Lab capture.

## References
- [vsftpd_234_backdoor.rb](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/unix/ftp/vsftpd_234_backdoor.rb) — USER ending in ":)"
- [proftpd_133c_backdoor.rb](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/unix/ftp/proftpd_133c_backdoor.rb) — HELP ACIDBITCHEZ
- [proftpd_modcopy_exec.rb](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/unix/ftp/proftpd_modcopy_exec.rb) — SITE CPFR/CPTO
- [CVE-2011-2523](https://www.cve.org/CVERecord?id=CVE-2011-2523) — vsftpd 2.3.4 backdoor
- [CVE-2015-3306](https://www.cve.org/CVERecord?id=CVE-2015-3306) — ProFTPD mod_copy
- [T1210](https://attack.mitre.org/techniques/T1210/) — Exploitation of Remote Services
