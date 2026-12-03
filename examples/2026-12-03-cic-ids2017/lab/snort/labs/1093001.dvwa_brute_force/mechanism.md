# Mechanism: Password guessing against DVWA through Selenium

**Who is who:** the attacker (or client) is the lab `generator` service, a Selenium 4 script driving headless Chromium; the victim is the `victim` service, DVWA on port 80 (Apache, PHP, MySQL), security level low. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium + Chromium)
  participant V as Victim (DVWA)
  A->>V: create database, log in, security=low
  loop one guess about every 2 s
    A->>V: submit user name and a guessed password
    V-->>A: failure message (or welcome)
  end
```

DVWA has two password forms. The Brute Force module sends the form by GET (username, password, Login=Login in the query) and answers "Username and/or password incorrect." on a miss. The login page sends a POST with username, password, Login and a CSRF user_token and, on a miss, redirects back to login.php, which shows "Login failed". A guessing tool submits one form after another far faster than a person retrying a typo. A detector counts password submissions (or failure messages) per client in a time window.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Selenium
  participant V as DVWA
  loop 81 guesses
    A->>V: GET /vulnerabilities/brute/?username=admin&password=..&Login=Login
    V-->>A: Username and/or password incorrect. (last: Welcome)
  end
```

## attack-login.pcap

```mermaid
sequenceDiagram
  participant A as Selenium
  participant V as DVWA
  loop 41 guesses
    A->>V: GET /login.php (new user_token)
    A->>V: POST /login.php username, password, Login, user_token
    V-->>A: 302 to login.php, "Login failed" (last: index.php)
  end
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as People (Selenium)
  participant V as DVWA
  C->>V: brute page, 2 typos then the right password, 7 s apart
  C->>V: login.php as pablo, 1 typo then success
  C->>V: login.php as gordonb, 3 typos then success
```

## References
- [DVWA login.php](https://github.com/digininja/DVWA/blob/master/login.php) - POST form with user_token, "Login failed"
- [DVWA brute low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/brute/source/low.php) - GET form, "Username and/or password incorrect."
- [MITRE ATT&CK T1110.001](https://attack.mitre.org/techniques/T1110/001/) - Brute Force: Password Guessing
- [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) - Password Brute Forcing
- [CAPEC-112](https://capec.mitre.org/data/definitions/112.html) - Brute Force
