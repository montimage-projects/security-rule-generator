# Mechanism: a Mirai-infected host scans, brute-forces and logs in again; a bystander logs in throughout (reimplemented)

**Who is who:** the infected host is the lab's `generator` service at `198.51.100.226`, which runs a Python reimplementation of the scanner and login client; the victim is the lab's `victim` service at `198.51.100.225`, BusyBox telnetd with the throwaway lab-only account `admin:admin`; the bystander is the lab's `bystander` service at `198.51.100.253`, an ordinary telnet user of the same server. The traffic comes from a reimplementation of the documented behaviour, not from Mirai's bot.

```mermaid
sequenceDiagram
  participant B as Bystander
  participant I as Infected host (generator)
  participant V as Victim (telnetd)
  B->>V: ordinary admin login, repeated for the whole run
  Note over I: attack only
  I->>V: scanner SYNs, seq = victim IPv4 integer
  loop credential table attempts
    I->>V: telnet username and password guess
    V-->>I: login incorrect
  end
  I->>V: admin/admin
  Note over I: quiet gap, both modes
  I->>V: one more ordinary login
```

How it works: the public Mirai scanner sends TCP SYNs mainly to port 23, about every tenth to 2323, and writes the destination address into the SYN sequence number; a device that sends them is already infected. After a telnet service answers, the brute-forcer tries entries from a public default-credential table. An IDS that sees the scan can tag the scanning host and keep flagging what it sends next.

What a detector keys on: SYNs whose raw sequence number equals the destination IPv4 address (the infected host is their source). A host-tagging rule then flags the later packets from and to that host — the brute force and the later login — and must leave the bystander's logins alone.

How this lab produces it: a copy of the cyberlab `mirai-telnet` lab. `mirai_reimpl.py` is unchanged; `host_run.sh` runs its modes one after another on the infected host (attack: `scan`, `bruteforce`, `TAIL_SECONDS` of quiet, `benign`; benign: `benign`, the same quiet, `benign`), and the bystander loops the `benign` mode. The scan sends only inside the RFC 5737 TEST-NET subnet; the bystander's address is outside the 24 unheld addresses it probes, so the infected host and the bystander never exchange a packet.

## attack.pcap

```mermaid
sequenceDiagram
  participant B as Bystander
  participant I as Infected host (generator)
  participant U as Unheld lab addresses
  participant V as Victim (telnetd)
  B->>V: ordinary login before the scan
  loop 24 unheld targets
    I->>U: ARP who-has
  end
  loop 26 victim probes
    I->>V: SYN seq = victim IPv4 integer
  end
  loop admin/password, admin/12345
    I->>V: telnet login guess
    V-->>I: Login incorrect
  end
  I->>V: admin/admin
  V-->>I: shell prompt
  B->>V: ordinary logins continue
  Note over I: quiet gap of at least 5 s
  I->>V: ordinary admin login
```

The attack trace holds the documented scanner fingerprint, the failed public-table logins and the successful one, then a later ordinary login from the same host, while the bystander logs in before and after the attack. It is a real lab capture of a safe reimplementation, not a malware execution.

## benign.pcap

```mermaid
sequenceDiagram
  participant B as Bystander
  participant I as Same host (generator)
  participant V as Victim (telnetd)
  B->>V: ordinary logins for the whole run
  I->>V: ordinary admin logins
  Note over I: same quiet gap
  I->>V: ordinary admin logins
```

The benign twin has the same two hosts and the same gap with ordinary logins only: no scanner SYN, no failed login.

## References
- [jgamblin/Mirai-Source-Code `mirai/bot/scanner.c`](https://github.com/jgamblin/Mirai-Source-Code/blob/master/mirai/bot/scanner.c) — public mirror documenting the scanner's ports, sequence-number assignment, login loop and credential table; read as data, never executed
- [CWE-307: Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html) — weakness behind unrestricted password guessing
- [CAPEC-49: Password Brute Forcing](https://capec.mitre.org/data/definitions/49.html) — brute-force behaviour pattern
- [MITRE ATT&CK T1110.001: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — technique for guessing credentials
- [MITRE ATT&CK T1046: Network Service Discovery](https://attack.mitre.org/techniques/T1046/) — the scanner's search for telnet services
- [RFC 854: Telnet Protocol Specification](https://www.rfc-editor.org/rfc/rfc854.html) — telnet protocol used by the victim and clients
