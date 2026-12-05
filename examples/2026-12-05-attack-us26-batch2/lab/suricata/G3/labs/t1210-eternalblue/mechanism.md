# Mechanism: EternalBlue (MS17-010, CVE-2017-0144) SMB1 transaction markers

**Who is who:** the attacker is 10.0.0.66 running Metasploit; the victim is 10.0.0.20, an SMB1 server. Crafted traces (synthetic, `gen.py`, standard library only): fixed addresses, named in each trace's Roles line.

```mermaid
sequenceDiagram
  participant A as 10.0.0.66 (Metasploit)
  participant V as 10.0.0.20 (SMB1 server)
  A->>V: TRANSACTION PeekNamedPipe FID 0 \PIPE\
  V-->>A: STATUS_INSUFF_SERVER_RESOURCES (unpatched)
  A->>V: NT_TRANSACT (function 0, TotalDataCount > 0x10000)
  A->>V: TRANS2_SECONDARY fragments (FEA list)
```

EternalBlue overflows the SMB1 server while it converts an OS/2 FEA list larger than 0x10000 bytes. Metasploit sends the list in an NT_TRANSACT request with an undefined function code 0 and finishes it with TRANS2_SECONDARY messages, a mix that normal clients never produce. Its vulnerability check sends a PeekNamedPipe transaction on FID 0 and its DoublePulsar check a TRANS2 SESSION_SETUP (subcommand 0x000e, reserved). The rules key on those header fields only.

## attack-check.pcap
Roles: attacker = 10.0.0.66, victim = 10.0.0.20

```mermaid
sequenceDiagram
  participant A as 10.0.0.66
  participant V as 10.0.0.20
  A->>V: PeekNamedPipe FID 0, TRANS2 SESSION_SETUP MID 65
```

Rules 1092341 and 1092342 fire. Synthetic (crafted).

## attack-exploit.pcap
Roles: attacker = 10.0.0.66, victim = 10.0.0.20

```mermaid
sequenceDiagram
  participant A as 10.0.0.66
  participant V as 10.0.0.20
  A->>V: NT_TRANSACT function 0, 2 TRANS2_SECONDARY (zero data)
```

Rule 1092340 fires. Synthetic (crafted).

## benign.pcap
Roles: client = 10.0.0.15, server = 10.0.0.20

```mermaid
sequenceDiagram
  participant C as 10.0.0.15
  participant V as 10.0.0.20
  C->>V: NetShareEnum over LANMAN, FIND_FIRST2, NOTIFY_CHANGE
```

All three rules stay silent. Synthetic (crafted).

## References
- [ms17_010_eternalblue.rb](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/windows/smb/ms17_010_eternalblue.rb) — send_big_trans2, send_trans2_second
- [smb_ms17_010.rb](https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/scanner/smb/smb_ms17_010.rb) — PeekNamedPipe FID 0 check, DoublePulsar knock
- [CVE-2017-0144](https://www.cve.org/CVERecord?id=CVE-2017-0144)
- [T1210](https://attack.mitre.org/techniques/T1210/)
- [ET Open rules](https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz) — ETERNALBLUE probe and exploit signatures
