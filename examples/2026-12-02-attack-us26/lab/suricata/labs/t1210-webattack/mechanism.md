# Mechanism

Who is who:
- generator: the attacker's browser automation (selenium in the original dataset, a stdlib client here)
- victim: web server (nginx standing in for DVWA)

DVWA exposes deliberately vulnerable modules. XSS: script markup in a parameter is echoed into the page. Brute force: the login form is submitted again and again with guessed passwords. Command injection: the ping form passes ip to a shell, so a separator (; | && backtick $()) appends a command.

```mermaid
sequenceDiagram
  participant G as generator (attacker)
  participant V as victim (web app)
  G->>V: GET /vulnerabilities/xss_r/?name=%3Cscript%3E...
  G->>V: GET /vulnerabilities/brute/?username=admin&password=guess (x25)
  G->>V: POST /vulnerabilities/exec/ ip=127.0.0.1;cat /etc/passwd
  V-->>G: 200 OK
```

## attack-xss.pcap

Reflected XSS in name (GET) and stored XSS in mtxMessage (POST).

```mermaid
flowchart LR
  A[attacker] -->|GET name=XSS x9, POST mtxMessage=XSS x5| V[victim]
```

## attack-brute.pcap

25 password guesses through the brute module (GET).

```mermaid
flowchart LR
  A[attacker] -->|GET password=guess x25| V[victim]
```

## attack-brute-post.pcap

25 password guesses through login.php (POST).

```mermaid
flowchart LR
  A[attacker] -->|POST password=guess x25| V[victim]
```

## attack-cmdi.pcap

8 command-injection attempts through the exec module.

```mermaid
flowchart LR
  A[attacker] -->|POST ip=addr;cmd x8| V[victim]
```

## benign.pcap

A normal session.

```mermaid
flowchart LR
  U[user] -->|1 login, pages, guestbook, ping| V[victim]
```

## References
- T1210 Exploitation of Remote Services: https://attack.mitre.org/techniques/T1210/
- T1110.001 Password Guessing: https://attack.mitre.org/techniques/T1110/001/
- CAPEC-63: https://capec.mitre.org/data/definitions/63.html
- CAPEC-88: https://capec.mitre.org/data/definitions/88.html
- CAPEC-49: https://capec.mitre.org/data/definitions/49.html
- DVWA: https://github.com/digininja/DVWA
