# Mechanism: Caldera stockpile ability d754878c (Exfil Compressed Archive to FTP Server) run verbatim against vsftpd vs normal FTP use

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack.pcap, the ability's linux command verbatim (curl -T staged.tar.gz, RemoteName <ts>-exfil-<paw>-staged.tar.gz), attack-gpg.pcap, the same after the password-protected compress ability
  V-->>G: server replies
```

Attack traces: attack.pcap: the ability's linux command verbatim (curl -T staged.tar.gz, RemoteName <ts>-exfil-<paw>-staged.tar.gz); attack-gpg.pcap: the same after the password-protected compress ability.
Benign traces: benign.pcap: upload notes.txt, download, list; lookalike-archive.pcap: a benign tar.gz backup upload.
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

## attack.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack traffic
```

Real lab capture of mode attack; the rule must fire.

## attack-gpg.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack-gpg traffic
```

Real lab capture of mode attack-gpg; the rule must fire.

## benign.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: benign traffic
```

Real lab capture of mode benign; must stay silent (look-alike traces are reported only).

## lookalike-archive.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: lookalike-archive traffic
```

Real lab capture of mode lookalike-archive; must stay silent (look-alike traces are reported only).

## References
- [MITRE ATT&CK](https://attack.mitre.org/) — T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol (attack.mitre.org/techniques/T1048/003/)
