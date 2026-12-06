# Mechanism: http-delivery

## Who is who
- 198.51.100.20 (victim, hostname web) — Apache serving the delivery content and an inert CGI web shell.
- 198.51.100.21 (generator) — curl client (the victim browser in drive-by/phish modes; the attacker in the web-shell mode).
- capture — tcpdump in the victim's network namespace, filter tcp port 80.

```mermaid
sequenceDiagram
    participant C as curl 198.51.100.21
    participant S as Apache 198.51.100.20
    C->>S: GET /update.hta | /payload.exe | /cgi-bin/shell.cgi?cmd=... | /invoice.pdf.exe
    S-->>C: 200 HTA / MZ stub / fixed web-shell string
```

Every delivered artifact is inert: the executables are an MZ header followed by text and no code, and the web shell never runs a command (it echoes one fixed string).

## driveby-html-compiler.pcap
T1189 Drive-by Compromise (HTML Exploit I, HTML Application): GET /update.hta returns Content-Type application/hta with an hta:application element and a CreateObject("WScript.Shell") marker. Reimplements the HTA drive-by that the dataset's Shadyantra produces.

## driveby-exe-download.pcap
T1189 Drive-by Compromise (HTML Exploit II): a refresh page drives GET /payload.exe, served as application/x-msdownload with an inert MZ body.

## webshell.pcap
T1505.003 Web Shell: GET /cgi-bin/shell.cgi?cmd=id, ?cmd=whoami and a POST cmd= body; the inert CGI returns "uid=0(root) ...". Reimplements the Metasploit-style cmd= web-shell wire pattern with no execution.

## phish-link-download.pcap
T1566.002 Spearphishing Link: GET /login/ (cloned portal page) then GET /invoice.pdf.exe (double-extension inert payload). Reimplements the SEToolkit/Metasploit site-clone + payload-download chain.

## benign-browse.pcap
Benign: ordinary browsing of /, /index.html and /style.css with a normal browser User-Agent; no executable, HTA or web-shell request.

## References
- T1189 Drive-by Compromise — https://attack.mitre.org/techniques/T1189/
- T1505.003 Web Shell — https://attack.mitre.org/techniques/T1505/003/
- T1566.002 Spearphishing Link — https://attack.mitre.org/techniques/T1566/002/
- HTA (HTML Application), MSHTA — https://attack.mitre.org/techniques/T1218/005/
