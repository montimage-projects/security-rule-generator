# Mechanism: nmap -sV --script vuln, dirb and gobuster against an nginx web server vs normal browsing

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: nmap-vuln.pcap, nmap -sV --script vuln -p 22,80, dirb.pcap, dirb small.txt, gobuster.pcap, gobuster dir small.txt
  V-->>G: server replies
```

Attack traces: nmap-vuln.pcap: nmap -sV --script vuln -p 22,80; dirb.pcap: dirb small.txt; gobuster.pcap: gobuster dir small.txt.
Benign traces: benign.pcap: a browser-like client fetching pages (21 requests, 6 404s).
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

## nmap-vuln.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: nmap-vuln traffic
```

Real lab capture of mode nmap-vuln; the rule must fire.

## dirb.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: dirb traffic
```

Real lab capture of mode dirb; the rule must fire.

## gobuster.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: gobuster traffic
```

Real lab capture of mode gobuster; the rule must fire.

## benign.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: benign traffic
```

Real lab capture of mode benign; must stay silent (look-alike traces are reported only).

## References
- [MITRE ATT&CK](https://attack.mitre.org/) — T1595.002 Vulnerability Scanning; T1595.003 Wordlist Scanning (attack.mitre.org)
