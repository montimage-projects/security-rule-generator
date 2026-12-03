# Mechanism: Cross-site scripting against DVWA through Selenium

**Who is who:** the attacker (or client) is the lab `generator` service, a Selenium 4 script driving headless Chromium; the victim is the `victim` service, DVWA on port 80, security level low. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium + Chromium)
  participant V as Victim (DVWA)
  A->>V: reflected payload in the name parameter (GET)
  V-->>A: page echoes the markup unescaped
  A->>V: stored payload in the guestbook (POST)
  A->>V: DOM payload in the default parameter (GET)
```

At level low DVWA writes the name parameter (xss_r) and the guestbook fields (xss_s) into the page without escaping, and the xss_d page writes the default parameter into the document from JavaScript. An attacker sends HTML markup that runs script: a script tag, a tag with an on-event handler, or a javascript: URL. A detector looks for that markup in the decoded URI or form body.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Selenium
  participant V as DVWA
  A->>V: 8 x GET /vulnerabilities/xss_r/?name=<script>.. / onerror / javascript:
  A->>V: 4 x POST /vulnerabilities/xss_s/ txtName, mtxMessage with markup
  A->>V: 3 x GET /vulnerabilities/xss_d/?default=<script>..
  A->>V: 1 x GET xss_r with %253Cscript (double-encoded)
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as User (Selenium)
  participant V as DVWA
  C->>V: names Alice, O'Brien, Tom & Jerry, I <3 this lab
  C->>V: guestbook text naming script and onload
  C->>V: default=English, French, Spanish, German
```

## References
- [DVWA xss_r low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/xss_r/source/low.php) - reflected sink
- [DVWA xss_s low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/xss_s/source/low.php) - stored sink
- [DVWA xss_d index.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/xss_d/index.php) - DOM sink
- [MITRE ATT&CK T1059.007](https://attack.mitre.org/techniques/T1059/007/) - JavaScript
- [MITRE ATT&CK T1190](https://attack.mitre.org/techniques/T1190/) - Exploit Public-Facing Application
- [CAPEC-63](https://capec.mitre.org/data/definitions/63.html) - Cross-Site Scripting (XSS)
- [CAPEC-591](https://capec.mitre.org/data/definitions/591.html) - Reflected XSS
- [CAPEC-592](https://capec.mitre.org/data/definitions/592.html) - Stored XSS
