# Mechanism: DVWA cross-site scripting (reflected, stored, DOM)

**Who is who:** the attacker is the `generator` service, a headless Chromium driven by Selenium that types XSS payloads into DVWA's forms and URLs; the victim is the `victim` service, the real DVWA 1.10. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium/Chromium)
  participant V as Victim (DVWA)
  A->>V: GET /vulnerabilities/xss_r/?name=<script>... (reflected)
  V-->>A: page echoes the markup back
  A->>V: POST /vulnerabilities/xss_s/ mtxMessage=<script>... (stored)
  A->>V: GET /vulnerabilities/xss_d/?default=<script>... (DOM)
```

How it works: the attacker injects HTML/JavaScript into a parameter the page echoes (reflected/DOM) or stores (stored); when rendered it runs in a visitor's browser. What a detector keys on: script markup — `<script`, event handlers (`onerror=`, `onload=`, `onmouseover=`), `javascript:` URLs, `<svg`/`<img` tags — in the request URI (rule 1094010) or the decoded form body (rule 1094011). Chrome encodes spaces in a GET form as `+`, which `http.uri` leaves in place.

## attack.pcap
```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as DVWA
  loop 12 reflected payloads
    A->>V: GET /vulnerabilities/xss_r/?name=<payload>
    V-->>A: Hello <payload> (echoed)
  end
```
12 reflected-XSS GETs; rule 1094010 fires.

## attack-stored.pcap
```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as DVWA
  loop 5 guestbook posts
    A->>V: POST /vulnerabilities/xss_s/ txtName=..&mtxMessage=<payload>
  end
```
5 stored-XSS POSTs (message <= 50 chars, DVWA's maxlength); rule 1094011 fires.

## attack-dom.pcap
```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as DVWA
  loop 4 DOM payloads
    A->>V: GET /vulnerabilities/xss_d/?default=<payload>
  end
```
4 DOM-XSS GETs in the `default` parameter; rule 1094010 fires (payload is in the URI).

## benign.pcap
```mermaid
sequenceDiagram
  participant U as User
  participant V as DVWA
  U->>V: ordinary names (apostrophe, < and >, &), guestbook messages, language choices
```
Ordinary names and guestbook text mentioning "javascript" and "onload" as words, 4 language choices; rules 1094010-1094011 stay silent.

## References
- [MITRE ATT&CK T1059.007 JavaScript](https://attack.mitre.org/techniques/T1059/007/) — scripting executed in the browser
- [CAPEC-63 Cross-Site Scripting](https://capec.mitre.org/data/definitions/63.html), [CAPEC-591 Reflected XSS](https://capec.mitre.org/data/definitions/591.html), [CAPEC-592 Stored XSS](https://capec.mitre.org/data/definitions/592.html), [CAPEC-588 DOM-Based XSS](https://capec.mitre.org/data/definitions/588.html)
- [DVWA](https://github.com/digininja/DVWA) — the victim web application
