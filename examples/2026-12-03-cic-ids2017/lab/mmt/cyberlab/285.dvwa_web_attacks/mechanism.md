# Mechanism: DVWA web attacks through a Selenium-driven browser (password guessing, XSS, SQL injection)

**Who is who:** the attacker is the `generator` service, a headless Chromium driven by Selenium; the victim is the `victim` service, the real DVWA (Apache, PHP, MariaDB in one container). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, Selenium + Chromium)
  participant V as Victim (DVWA)
  A->>V: GET /setup.php, POST create_db (reset)
  A->>V: POST /login.php admin/password, POST /security.php low
  loop each guess or payload
    A->>V: form submit (GET ?username=..&password=.. / ?id=.. / ?name=.., or POST guestbook)
    V-->>A: 200 page (failure message, query rows or the reflected text)
  end
```

The browser fills and submits DVWA's own forms, so every request carries real browser headers, cookies (PHPSESSID, security=low) and the form's encoding (spaces as +, quotes as %27, < as %3C). Password guessing repeats the login form with a new password each time; DVWA at security low has no lockout and no delay, and answers each wrong guess with "Username and/or password incorrect." (brute page) or a redirect to the login page with "Login failed" (login.php). XSS puts HTML or script in a parameter that DVWA writes back into the page unescaped (reflected: name; stored: the guestbook; DOM: default). SQL injection puts SQL syntax in the id parameter that DVWA pastes into its query.

What a detector keys on: for guessing, many different password values from one client to one server in a short time (a person retries two or three times); for XSS and SQLi, markup or SQL grammar in a parameter value, after URL decoding.

## attack-brute.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (DVWA)
  loop 10 wrong + 1 right, ~0.3 s apart
    A->>V: POST /login.php username=admin&password=<guess>&Login=Login&user_token=..
    V-->>A: 302 to login.php (Login failed) / index.php
  end
  loop 30 wrong + 1 right, ~0.3 s apart
    A->>V: GET /vulnerabilities/brute/?username=admin&password=<guess>&Login=Login
    V-->>A: 200 "Username and/or password incorrect." / "Welcome to the password protected area admin"
  end
```

Rule 285 fires. DVWA answers in gzip (Content-Encoding: gzip), so the failure text is not readable on the wire.

## attack-brute-slow.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (DVWA)
  loop 23 wrong + 1 right, one every ~7.5 s
    A->>V: GET /vulnerabilities/brute/?username=admin&password=<guess>&Login=Login
    V-->>A: 200 "Username and/or password incorrect."
  end
```

A slow, steady guesser (fewer than 10 per minute): rule 285 (10 in 300 s) fires, a 10-per-minute candidate stays silent.

## attack-xss.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (DVWA)
  loop 8 reflected payloads
    A->>V: GET /vulnerabilities/xss_r/?name=<script>... (URL-encoded)
    V-->>A: 200 page with the payload written back
  end
  loop 4 stored payloads
    A->>V: POST /vulnerabilities/xss_s/ txtName=..&mtxMessage=<img onerror=..>&btnSign=..
  end
  A->>V: GET /vulnerabilities/xss_d/?default=<script>... (x2)
```

Rule 286 fires on each payload request.

## attack-sqli.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (DVWA)
  loop 8 payloads, 0.5 s apart
    A->>V: GET /vulnerabilities/sqli/?id=1' union select user, password from users#&Submit=Submit
    V-->>A: 200 rows or SQL error
  end
  loop 3 blind payloads
    A->>V: GET /vulnerabilities/sqli_blind/?id=1' and sleep(1)#&Submit=Submit
  end
```

A short burst (under a minute): rule 287 fires on each payload request.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant V as Server (DVWA)
  C->>V: POST /login.php (typo), then the right password
  C->>V: browse instructions, about, brute (1 wrong, 1 right)
  C->>V: sqli id=1..3, sqli_blind id=1, xss_r names (O'Neil & Sons), guestbook messages
```

A normal DVWA user with ordinary values; rules 285-287 stay silent.

## References
- [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — guessing passwords for one account
- [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) — SQL injection against a web application
- [T1059.007 Command and Scripting Interpreter: JavaScript](https://attack.mitre.org/techniques/T1059/007/) — script run in the victim's browser by XSS
- [CAPEC-49 Password Brute Forcing](https://capec.mitre.org/data/definitions/49.html), [CAPEC-112 Brute Force](https://capec.mitre.org/data/definitions/112.html)
- [CAPEC-63 Cross-Site Scripting](https://capec.mitre.org/data/definitions/63.html), [CAPEC-591 Reflected XSS](https://capec.mitre.org/data/definitions/591.html), [CAPEC-592 Stored XSS](https://capec.mitre.org/data/definitions/592.html)
- [CAPEC-66 SQL Injection](https://capec.mitre.org/data/definitions/66.html)
- [CWE-307](https://cwe.mitre.org/data/definitions/307.html), [CWE-79](https://cwe.mitre.org/data/definitions/79.html), [CWE-89](https://cwe.mitre.org/data/definitions/89.html) (links not checked)
- [DVWA source](https://github.com/digininja/DVWA) — vulnerabilities/brute, xss_r, xss_s, xss_d, sqli, sqli_blind (security low)
