# Mechanism: SQL injection against DVWA (sqlmap and manual)

**Who is who:** the attacker (or client) is the lab `generator` service, running sqlmap 1.10.11 or a python-requests client with a Firefox User-Agent; the victim is the `victim` service, DVWA (Apache, PHP, MariaDB) on port 80, security level low. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (DVWA)
  A->>V: create database, log in, security=low
  loop sqlmap probes
    A->>V: GET /vulnerabilities/sqli/?id=1 plus payload
    V-->>A: page, or MySQL syntax error
  end
```

DVWA low.php puts the id parameter inside a quoted SQL string and prints mysqli_error() on failure. An attacker closes the quote and adds boolean tests, UNION SELECT or error functions (CAPEC-66). A detector keys on SQL syntax in the URI or form body, on the sqlmap User-Agent, and on the MySQL error text in replies.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as sqlmap
  participant V as DVWA
  loop about 180 requests
    A->>V: boolean, error-based, UNION payloads in id
    V-->>A: pages, 34 with a SQL error
  end
```

Real capture. Rules 1091010, 1091012 and 1091013 fire.

## attack-manual.pcap

```mermaid
sequenceDiagram
  participant A as Manual attacker
  participant V as DVWA
  A->>V: 4 GET payloads
  A->>V: 2 POST payloads
  V-->>A: results, one SQL error
```

Real capture. Rules 1091010, 1091011 and 1091013 fire.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as User (generator)
  participant V as DVWA
  loop id 1 to 5
    C->>V: GET lookup
  end
  C->>V: 2 POST lookups, a search with union/select words
```

Real capture. Rules 1091010-1091013 stay silent.

## References
- [DVWA sqli low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli/source/low.php) — the vulnerable query
- [sqlmap settings.py](https://github.com/sqlmapproject/sqlmap/blob/master/lib/core/settings.py) — default User-Agent
- [MITRE ATT&CK T1190](https://attack.mitre.org/techniques/T1190/) — Exploit Public-Facing Application
- [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) — SQL Injection
