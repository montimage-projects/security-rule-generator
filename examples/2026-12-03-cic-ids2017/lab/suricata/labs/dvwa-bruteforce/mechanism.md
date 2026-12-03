# Mechanism: DVWA login brute force (password guessing)

**Who is who:** the attacker is the `generator` service, a headless Chromium driven by Selenium that fills DVWA's login forms with passwords from a common-password list; the victim is the `victim` service, the real DVWA 1.10 web app (Apache, MariaDB). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium/Chromium)
  participant V as Victim (DVWA)
  A->>V: GET /setup.php, create DB, log in as admin
  loop 40 wrong guesses + 1 right (GET Brute Force module, or POST login.php)
    A->>V: username=admin&password=<guess>
    V-->>A: "Username and/or password incorrect." (or "Login failed")
  end
  A->>V: the last guess is the right password
  V-->>A: "Welcome to the password protected area"
```

How it works: each guess is one HTTP request carrying `password=`; a password-list driver sends one request per guess, far faster and more often than a person. What a detector keys on: the rate of `password=` requests from one source (rules 1094001 GET, 1094002 POST), and the rate of DVWA failure replies to one client (rule 1094003). A person logs in once or twice.

## attack.pcap
```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as DVWA
  loop 41 GET /vulnerabilities/brute/?username=admin&password=<guess>&Login=Login
    A->>V: guess
    V-->>A: incorrect (40x) / Welcome (1x)
  end
```
41 GET guesses on the Brute Force module at browser pace; rules 1094001 and 1094003 fire.

## attack-slow.pcap
```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as DVWA
  loop 30 guesses, one every ~5 s
    A->>V: GET guess
    V-->>A: incorrect
  end
```
A slow guesser (one every ~5 s) to test the window; rules 1094001 and 1094003 still fire inside their windows.

## attack-post.pcap
```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as DVWA
  loop 41 POST /login.php username=admin&password=<guess>&user_token=...
    A->>V: guess (with the CSRF token taken from the form)
    V-->>A: redirect to login.php, "Login failed" (40x) / index (1x)
  end
```
41 POST login guesses, each carrying the `user_token` the browser read from the form; rule 1094002 fires.

## benign.pcap
```mermaid
sequenceDiagram
  participant U as User (Chromium)
  participant V as DVWA
  U->>V: 2 login typos, then the right password
  U->>V: browse pages, one wrong + one right Brute Force try, change password
```
One ordinary user: a couple of typos then success, browsing, a password change; rules 1094001-1094003 stay silent (under threshold).

## References
- [MITRE ATT&CK T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — the technique the Web Attack - Brute Force capture is labelled with
- [CAPEC-49 Password Brute Forcing](https://capec.mitre.org/data/definitions/49.html) — the attack pattern
- [DVWA](https://github.com/digininja/DVWA) — the victim web application
