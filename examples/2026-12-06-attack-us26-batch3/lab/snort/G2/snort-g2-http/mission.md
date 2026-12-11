# Mission: http-delivery

> snort-G2 writer copy of the batch-3 G2 lab (compose project cyberlab-attack-us26-b3-snort-g2-*, TEST-NET-3 subnet); the extra modes are listed under Traces.

Goal: traces of web-delivery attacks and benign browsing over HTTP, for batch-3 ATT&CK web-delivery detection rules (security-rule-generator #91).
Scope: HTTP (TCP 80) between a real Apache victim and a curl client; one lab, several attack modes plus a benign mode.
Consumer: detection-rule skills (Snort 3, Suricata 7, mmt-security).
Standards: ATT&CK T1189 (Drive-by Compromise), T1505.003 (Server Software Component: Web Shell), T1566.002 (Phishing: Spearphishing Link).
Method: a real Apache web server serves the delivery content; curl is the client. The HTA drive-by page, the executable download, the phishing-link payload and the web shell are inert stand-ins (an MZ header with no code; a CGI that only echoes a fixed string). Departure from the dataset tools: Shadyantra (T1189) and Metasploit/SEToolkit (T1505.003, T1566.002) are reimplemented so the wire shows the documented markers (application/hta HTA page, MZ executable download, cmd= web-shell request, double-extension link payload) with no working exploit.
Tool version: Apache 2.4.x (Debian 12-slim), curl (Debian 12). Era: 2024-01..2026-05.
Generator: lab — a real Apache server and a real curl client; reason: real HTTP framing, headers and MIME types.
Server/client: victim builds ./victim-image (Apache); generator builds ./client-image (curl).
Traces:
- driveby-html-compiler.pcap — T1189 (HTML Exploit I): a browser GETs /update.hta and the server returns an HTA (HTML Application) page (Content-Type application/hta) containing the hta:application element and a WScript.Shell marker.
- driveby-exe-download.pcap — T1189 (HTML Exploit II): a page triggers a GET of /payload.exe, served as application/x-msdownload with an inert MZ body.
- webshell.pcap — T1505.003: an attacker drives an inert CGI web shell with ?cmd=id, ?cmd=whoami and a POST cmd= body; the shell returns one fixed canned string.
- phish-link-download.pcap — T1566.002: a victim follows a phishing link to a cloned login page (/login/) and then downloads the double-extension payload /invoice.pdf.exe (inert MZ).
- benign-browse.pcap — benign: ordinary intranet browsing of /, /index.html and /style.css.

- benign-hard.pcap — snort-G2 hard negative: ?cmd=view and a search query, a form POST (user/pass), and .pdf/.zip/.txt downloads (all 200).

## Log
- 2026-12-06: snort-G2 writer copy, extra modes added for hard negatives / threshold evidence.
- 2026-12-06: created for issue #91 batch 3 group G2 (email + web delivery labs).
