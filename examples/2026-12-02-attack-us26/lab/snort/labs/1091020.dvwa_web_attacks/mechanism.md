# Mechanism: Web-application attacks on DVWA through Selenium (brute force, command injection, XSS, file inclusion)

**Who is who:** the attacker (or client) is the lab `generator` service, a Selenium 4 script driving headless Chromium; the victim is the `victim` service, DVWA on port 80, security level low. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium + Chromium)
  participant V as Victim (DVWA)
  A->>V: create database, log in, security=low
  A->>V: brute-force form, ping form, name form, guestbook, page parameter
  V-->>A: pages with the injected results
```

Each DVWA module at level low passes input straight to a dangerous sink: a SQL login check (brute), shell_exec (exec), the page HTML (xss_r, xss_s) and include() (fi). The Selenium script fills the forms and clicks the buttons the way a person would, so requests carry a real Chromium framing. A detector keys on the attack strings in the URI or form body and on the rate of password guesses.

## attack-brute.pcap

```mermaid
sequenceDiagram
  participant A as Selenium
  participant V as DVWA
  loop 16 guesses, about 2 s apart
    A->>V: GET /vulnerabilities/brute/?username=admin&password=..
    V-->>A: incorrect, last one welcome
  end
```

Real capture. Rule 1091024 fires.

## attack-cmdi.pcap

```mermaid
sequenceDiagram
  participant A as Selenium
  participant V as DVWA
  loop 3 payloads
    A->>V: POST ip=127.0.0.1 then separator and command
    V-->>A: ping and command output
  end
```

Real capture. Rule 1091022 fires.

## attack-xss.pcap

```mermaid
sequenceDiagram
  participant A as Selenium
  participant V as DVWA
  A->>V: 3 reflected payloads in name
  A->>V: 2 stored payloads in the guestbook
```

Real capture. Rules 1091020 and 1091021 fire.

## attack-lfi.pcap

```mermaid
sequenceDiagram
  participant A as Selenium
  participant V as DVWA
  A->>V: page=../../etc/passwd, page=/etc/passwd, page=php://filter
```

Real capture. Rule 1091023 fires.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as User (Selenium)
  participant V as DVWA
  C->>V: one correct login, ip=127.0.0.1, name=Alice, guestbook text, page=include.php
```

Real capture. Rules 1091020-1091024 stay silent.

## References
- [DVWA vulnerabilities sources](https://github.com/digininja/DVWA/tree/master/vulnerabilities) — brute, exec, xss_r, xss_s, fi low.php
- [MITRE ATT&CK T1210](https://attack.mitre.org/techniques/T1210/) — Exploitation of Remote Services (dataset label)
- [MITRE ATT&CK T1190](https://attack.mitre.org/techniques/T1190/) — Exploit Public-Facing Application
- [CAPEC-63](https://capec.mitre.org/data/definitions/63.html) — Cross-Site Scripting
- [CAPEC-88](https://capec.mitre.org/data/definitions/88.html) — OS Command Injection
- [CAPEC-126](https://capec.mitre.org/data/definitions/126.html) — Path Traversal
- [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) — Password Brute Forcing
