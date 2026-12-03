# Mechanism: DVWA SQL injection (GET, blind, POST)

**Who is who:** the attacker is the `generator` service, a headless Chromium driven by Selenium that types SQL-injection payloads into DVWA's SQL Injection pages; the victim is the `victim` service, the real DVWA 1.10 with MariaDB. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium/Chromium)
  participant V as Victim (DVWA + MariaDB)
  A->>V: GET /vulnerabilities/sqli/?id=1' UNION SELECT user,password FROM users#
  V-->>A: MariaDB syntax error, or the dumped password hashes
```

How it works: the `id` parameter is concatenated into a SQL query; a quote and SQL keywords change the query to return extra rows or raise an error. What a detector keys on: SQL constructs (a quote with OR/AND, `UNION SELECT`, `ORDER BY`, `#`/`-- ` comments, `SLEEP(`) in the URI (rule 1094020) or the decoded form body (rule 1094021), and the MariaDB error / data leak in the response (rule 1094022). Chrome encodes spaces in a GET form as `+`.

## attack.pcap
```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as DVWA
  loop 15 payloads in ~1 min
    A->>V: GET /vulnerabilities/sqli/?id=<payload>
    V-->>A: SQL syntax error / First name:.. Surname:.. / password hashes
  end
```
15 injection payloads within about a minute (a short burst); rules 1094020 and 1094022 fire.

## attack-blind.pcap
```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as DVWA
  loop 7 boolean/time payloads
    A->>V: GET /vulnerabilities/sqli_blind/?id=<payload>
  end
```
7 blind payloads (AND 1=1 / 1=2, SLEEP); rule 1094020 fires.

## attack-post.pcap
```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as DVWA (security medium)
  loop 5 payloads, id in the POST body
    A->>V: POST /vulnerabilities/sqli/ id=<payload>
  end
```
5 POST payloads at security medium (the drop-down's option value rewritten, as a proxy would); rule 1094021 fires.

## benign.pcap
```mermaid
sequenceDiagram
  participant U as User
  participant V as DVWA
  U->>V: ids 1-5 on both pages, names and a message with "union"/"select" as words
```
Ordinary ids and look-alike words (O'Brien, "select a size", "union station"); rules 1094020-1094022 stay silent.

## References
- [MITRE ATT&CK T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) — the technique the Web Attack - SQL Injection capture is labelled with
- [CAPEC-66 SQL Injection](https://capec.mitre.org/data/definitions/66.html), [CAPEC-7 Blind SQL Injection](https://capec.mitre.org/data/definitions/7.html)
- [DVWA](https://github.com/digininja/DVWA) — the victim web application
