# Mechanism: SQL injection against DVWA through Selenium

**Who is who:** the attacker (or client) is the lab `generator` service, a Selenium 4 script driving headless Chromium; the victim is the `victim` service, DVWA on port 80 with MySQL, security level low. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium + Chromium)
  participant V as Victim (DVWA + MySQL)
  A->>V: GET /vulnerabilities/sqli/?id=1'&Submit=Submit
  V-->>A: You have an error in your SQL syntax
  A->>V: GET ?id=1' union select user, password from users#
  V-->>A: user names and password hashes
```

DVWA's SQL Injection page builds SELECT first_name, last_name FROM users WHERE user_id = '$id' from the id parameter and prints MySQL errors; the Blind page runs the same query and only says whether the user exists. The attacker closes the quote and appends boolean tests, ORDER BY, UNION SELECT, a SLEEP or a subquery. A detector looks for SQL syntax after a quote, UNION SELECT and injection functions in the decoded URI, and for the MySQL error text in the reply.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Selenium
  participant V as DVWA
  A->>V: 9 x sqli/?id= (quote, tautology, ORDER BY, UNION SELECT)
  A->>V: 5 x sqli_blind/?id= (boolean, SLEEP, SUBSTRING, subquery)
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as User (Selenium)
  participant V as DVWA
  C->>V: id=1..5 and 1, 3, 7
  C->>V: names O'Brien, union select menu, it's 1=1 simple (xss_r page)
```

## References
- [DVWA sqli low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli/source/low.php) - quoted id, mysqli_error printed
- [DVWA sqli_blind low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli_blind/source/low.php) - blind variant
- [MITRE ATT&CK T1190](https://attack.mitre.org/techniques/T1190/) - Exploit Public-Facing Application
- [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) - SQL Injection
