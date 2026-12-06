# Mission: Shadyantra exploit-kit landing request (snort-G2, US26 batch-3 re-run, #91)

- Goal: a cleartext HTTP request for the Shadyantra exploit kit's landing script, to gate the Snort signature rules 1093476 and 1093482 (T1189 drive-by captures); benign: ordinary HTTP requests to the same server.
- Consumer: snort-rule-generator: test_rule.sh --attack 1093476=shadyantra.pcap / 1093482=shadyantra.pcap, --benign benign.pcap
- Protocol: HTTP/1.1 on TCP 80, cleartext.
- Traces: shadyantra.pcap — two GET /shadyantra/exploitselector.php requests (IE 11 and Firefox User-Agents), answered 200 by a static nginx; benign.pcap — the http-payloads template's benign requests.
- Generator need: a byte pattern in single packets (request URI); lab capture.
- Template: http-payloads (nginx 1.27-alpine victim, stdlib Python client), labels attack-us26-b3r-snort-g2=1 added to every service.

## Fidelity (reimplementation)

- Kind: reimplementation of the kit's landing request, not the kit. Shadyantra (PHP + MySQL) was not run.
- Source: https://github.com/beetlestance/Exploit-Kit---Shadyantra/blob/c1f083880a4e610182420a2a395398e30ff1204a/README.md line 21 ("Client-side has to open srver_ip_address/shadyantra/exploitselector.php"). The repository was found with `gh search repos Shadyantra`; the URL the G2 lab README cites (github.com/MrSqar-Ye/Shadyantra) returns 404. That this kit is the dataset's "Shadyantra" is an assumption (same name, PHP kit served from Apache, matches "Apache, Shadyantra").
- Reproduced from source: the request path /shadyantra/exploitselector.php.
- Not reproduced: the kit's response (exploitselector.php line 144 sets `Content-Type: text/html; charset=Windows-1251`), its fingerprinting and Location redirects (lines 62, 83, 134, 163, 171), and any exploit (operator-supplied; the repository's exploits/ holds only browser-crash demos).
- Caveat: the trace was built from the same README line the rule matches, so it proves that the rule matches the request, not the shape of a real Shadyantra session.
