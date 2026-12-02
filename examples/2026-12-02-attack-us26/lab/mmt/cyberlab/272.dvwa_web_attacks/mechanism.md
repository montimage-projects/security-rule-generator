# Mechanism: Web application attacks against DVWA: XSS, command injection, file inclusion, login brute force (T1210)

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

Each DVWA module trusts one parameter: xss_r reflects `name`, xss_s stores `txtName` and `mtxMessage`, exec passes `ip` to a shell after ping, fi includes the file named by `page`, and brute checks `username` and `password` with no lockout. The attacker (in the dataset, driven by a Selenium framework, so the headers are a real browser's) puts the attack into that parameter. What a detector keys on: script markup (rule 272), a shell separator followed by a command (rule 273), traversal, system files or stream wrappers (rule 274) in the decoded request line or body, and many password submissions from one client in a minute (rule 275). This lab sends each module's documented attack forms, including the medium-level filter bypasses, to a static nginx: the request bytes and pacing are real, nothing runs.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (nginx)
  loop 10 XSS requests to xss_r, xss_d and xss_s
    A->>V: script tag, event handler or javascript URL in name or message
  end
  loop 8 command injection requests to exec
    A->>V: ip with a separator and a command
  end
  loop 8 file inclusion requests to fi
    A->>V: page with traversal, a system file or a stream wrapper
  end
```

Expected verdicts: rule 272 fires on the XSS requests, 273 on the command injection requests, 274 on the file inclusion requests (and on the one command injection that reads /etc/passwd). Real capture.

## attack-brute.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (nginx)
  loop 25 guesses, 0.4 s apart
    A->>V: GET brute with username admin and the next common password
    V->>A: 200 ok
  end
```

Expected verdict: rule 275 fires once (10 submissions within 60 s). Real capture.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant S as Server (nginx)
  loop 16 requests
    C->>S: names, guestbook text, ping of a normal address, include.php, searches
  end
  C->>S: one failed login, then the good login, 2-3 s apart
```

Expected verdicts: rules 272 to 275 stay silent (3 password submissions in the trace). Real capture.

## References
- [OWASP: Cross Site Scripting](https://owasp.org/www-community/attacks/xss/) — reflected and stored XSS vectors
- [OWASP: Command Injection](https://owasp.org/www-community/attacks/Command_Injection) — shell separators
- [OWASP: Path Traversal](https://owasp.org/www-community/attacks/Path_Traversal) — ../ sequences and encodings
- [DVWA vulnerabilities](https://github.com/digininja/DVWA/tree/master/vulnerabilities) — xss_r, xss_d, xss_s, exec, fi and brute sources
- [MITRE ATT&CK T1210 Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210/) — the technique
- [MITRE ATT&CK T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) — the technique
- [MITRE ATT&CK T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — brute force
- [CAPEC-63 Cross-Site Scripting](https://capec.mitre.org/data/definitions/63.html) — attack pattern
- [CAPEC-88 OS Command Injection](https://capec.mitre.org/data/definitions/88.html) — attack pattern
- [CAPEC-126 Path Traversal](https://capec.mitre.org/data/definitions/126.html) — attack pattern
- [CAPEC-49 Password Brute Forcing](https://capec.mitre.org/data/definitions/49.html) — attack pattern
