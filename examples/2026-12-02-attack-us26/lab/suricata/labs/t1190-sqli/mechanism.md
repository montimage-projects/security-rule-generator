# Mechanism

Who is who:
- generator: the attacker's browser or script, sending DVWA requests
- victim: web server (nginx standing in for DVWA)

DVWA builds its SQL query from the id parameter without escaping. The attacker closes the quoted value and appends SQL: a tautology (' or '1'='1), a UNION SELECT that returns other tables, a time delay (sleep), and a comment (#, -- ) to cut the rest of the query.

```mermaid
sequenceDiagram
  participant G as generator (attacker)
  participant V as victim (web app)
  G->>V: GET /vulnerabilities/sqli/?id=1%27+union+select+...
  V-->>G: 200 OK
  G->>V: POST /vulnerabilities/sqli/ id=1+union+select+...
  V-->>G: 200 OK
```

## attack.pcap

13 GET requests with injections in id.

```mermaid
flowchart LR
  A[attacker] -->|GET id=SQLi x13| V[victim]
```

## attack-post.pcap

5 POST requests with injections in the id form field.

```mermaid
flowchart LR
  A[attacker] -->|POST id=SQLi x5| V[victim]
```

## benign.pcap

Normal ids, look-alike words and names, form POSTs.

```mermaid
flowchart LR
  U[user] -->|GET id=1..5, searches, POST forms| V[victim]
```

## benign-body.pcap

Three non-form bodies (JavaScript, JSON, HTML) holding quote-# selectors, ||, ; and short words like ls, id, sh: look-alikes for the body rules.

```mermaid
flowchart LR
  U[user] -->|POST JS, POST JSON, PUT HTML| V[victim]
```

## References
- T1190 Exploit Public-Facing Application: https://attack.mitre.org/techniques/T1190/
- CAPEC-66 SQL Injection: https://capec.mitre.org/data/definitions/66.html
- DVWA: https://github.com/digininja/DVWA
