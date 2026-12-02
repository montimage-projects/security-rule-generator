# Mechanism: SQL injection against DVWA (T1190)

**Who is who:** the attacker (or client) is the lab's `generator` service, running web_client.py with Firefox 57 headers and a DVWA session cookie, one TCP connection per request; the victim (or server) is the `victim` service, a static nginx 1.27 standing in for DVWA that answers 200 to every request and runs nothing. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, browser-like client)
  participant V as Victim (nginx standing in for DVWA)
  loop one request per connection
    A->>V: GET or POST to a DVWA page, the attack in a parameter
    V->>A: 200 ok
  end
```

SQL injection puts SQL grammar into a parameter that the server pastes into a query: DVWA's sqli page builds `SELECT first_name, last_name FROM users WHERE user_id = '$id'` at security low (GET) and the same without quotes at medium (POST). A quote followed by OR, a tautology like 1=1, UNION SELECT or a trailing comment changes the query. What a detector keys on: SQL structure in the decoded parameter values, which normal values (numbers, names, words) never have; rule 269 looks for it in the request line and body after decoding twice, lower-casing and removing /**/ comments. This lab sends those forms in DVWA's id parameter to a static nginx: the request bytes are real, the server runs no SQL.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (nginx)
  loop 14 requests, 0.2 s apart
    A->>V: GET sqli or sqli_blind with id holding SQL, or POST id at medium
    V->>A: 200 ok
  end
```

Expected verdict: rule 269 fires on each of the 14 requests. Real capture.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant S as Server (nginx)
  loop 12 requests, 0.2 s apart
    C->>S: normal id values, searches with apostrophes, and-or words, select-from words
    S->>C: 200 ok
  end
```

Expected verdict: rule 269 stays silent. Real capture.

## References
- [OWASP: SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection) — tautologies, UNION, comments
- [DVWA sqli low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli/source/low.php) — the injectable id parameter (GET)
- [DVWA sqli medium.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli/source/medium.php) — POST id, numeric context
- [MITRE ATT&CK T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) — the technique
- [CAPEC-66 SQL Injection](https://capec.mitre.org/data/definitions/66.html) — the attack pattern
